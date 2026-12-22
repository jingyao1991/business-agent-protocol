// Strict JSON parsing for Merchant Agent Protocol receivers: duplicate object keys are
// rejected at any depth, before canonicalization or signature
// verification (docs/KNOWN-ISSUES.md #9).
//
// Canonical form is defined on the parsed value, and JSON.parse keeps
// the last duplicate: a business emitting duplicates could show this
// client a different signed document than another receiver sees.
// MerchantAgentProtocolClient therefore parses every business response through
// parseJsonStrict and refuses duplicates as a verification failure.
//
// Malformed JSON throws the platform SyntaxError unchanged;
// duplicates in well-formed JSON throw DuplicateJsonKeyError
// (code "merchant-agent-protocol.validation.duplicate_keys", the registered 400 /
// non-retryable validation code a Merchant Agent Protocol server surfaces for the same
// condition). Key comparison is on the decoded key, so "a" and
// "\u0061" collide. Zero dependencies.
export class DuplicateJsonKeyError extends SyntaxError {
    code = "merchant-agent-protocol.validation.duplicate_keys";
    key;
    path;
    constructor(key, path) {
        super(`duplicate JSON object key ${JSON.stringify(key)}` +
            (path ? ` at ${path}` : "") +
            "; duplicate keys are rejected before canonicalization");
        this.name = "DuplicateJsonKeyError";
        this.key = key;
        this.path = path;
    }
}
/**
 * Parse JSON text, rejecting duplicate object keys at any depth.
 * Returns exactly what JSON.parse returns for duplicate-free input.
 */
export function parseJsonStrict(text) {
    const value = JSON.parse(text); // malformed: platform error
    // Iterative scan of the (now known-valid) text, tracking the key
    // set of every open object. String values are skipped as tokens and
    // never mistaken for keys: expectingKey is only true right after
    // "{" or "," inside an object.
    const stack = [];
    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (ch === "{" || ch === "[") {
            const parent = stack[stack.length - 1];
            const path = !parent ? "" : parent.keys ? parent.currentPath : `${parent.path}[${parent.index}]`;
            stack.push({
                keys: ch === "{" ? new Set() : null,
                expectingKey: ch === "{",
                path,
                currentPath: path,
                index: 0,
            });
        }
        else if (ch === "}" || ch === "]") {
            stack.pop();
        }
        else if (ch === ",") {
            const top = stack[stack.length - 1];
            if (top?.keys)
                top.expectingKey = true;
            else if (top)
                top.index++;
        }
        else if (ch === '"') {
            let j = i + 1;
            while (text[j] !== '"')
                j += text[j] === "\\" ? 2 : 1;
            const top = stack[stack.length - 1];
            if (top?.keys && top.expectingKey) {
                const key = JSON.parse(text.slice(i, j + 1)); // decoded
                if (top.keys.has(key)) {
                    throw new DuplicateJsonKeyError(key, top.path ? `${top.path}.${key}` : key);
                }
                top.keys.add(key);
                top.expectingKey = false;
                top.currentPath = top.path ? `${top.path}.${key}` : key;
            }
            i = j;
        }
    }
    return value;
}
