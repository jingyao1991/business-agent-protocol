// Strict JSON parsing for Merchant Agent Protocol receivers: duplicate object keys are
// rejected at any depth, before canonicalization or signature
// verification (docs/KNOWN-ISSUES.md #9; docs/0.2-PROPOSAL.md,
// "Duplicate JSON keys: MUST reject").
//
// Why: canonical form is defined on the *parsed* value, and the
// platform parsers keep the last duplicate. A counterparty emitting
// duplicates can therefore make two receivers see different documents
// if their parsers differ (first-wins vs last-wins) -- exactly the
// parser-divergence hole a signed-document protocol must not have.
// Producers already MUST NOT emit duplicates; this is the receiver
// side of that rule.
//
// Semantics of parseJsonStrict(text):
//   * Malformed JSON throws the platform SyntaxError unchanged, so
//     existing malformed-JSON error codes (invalid_json /
//     malformed_json / JSON-RPC -32700 / ...) are preserved exactly.
//     Malformed wins over duplicate: a document that is not JSON at
//     all is reported as malformed, never as duplicate_keys.
//   * Well-formed JSON containing a duplicate object key at any depth
//     throws DuplicateJsonKeyError (a SyntaxError subclass carrying
//     code "merchant-agent-protocol.validation.duplicate_keys", the duplicated `key`, and
//     its dotted `path`). Key comparison is on the *decoded* key, so
//     "a" and "\u0061" collide, as do differently-escaped spellings
//     of the same string.
//   * Anything else returns exactly what JSON.parse returns.
//
// Implementation: JSON.parse first (validity + value), then one
// iterative scan of the raw text tracking object-key sets per nesting
// level. The scan only ever runs on text already known to be valid
// JSON, so it needs no error recovery; it is iterative, so deeply
// nested input cannot overflow the call stack here (JSON.parse's own
// limits apply first, as before). Zero dependencies.
//
// This is the one Node implementation the in-repo receivers share
// (gateway, registry, adapters, seller/appointments examples, kit,
// identity resolver). Implementations that must stay independent
// evidence -- examples/core-independent{,-python}, the conformance
// validator, the TS/Python SDKs, the TS reference -- carry their own
// copies of the same rule and must agree with this module; the
// canonical vectors (conformance/vectors/canonical.json) pin the
// rejection across all of them.

export const DUPLICATE_KEYS_CODE = "merchant-agent-protocol.validation.duplicate_keys";

export class DuplicateJsonKeyError extends SyntaxError {
  constructor(key, path) {
    super(`duplicate JSON object key ${JSON.stringify(key)}` +
      (path ? ` at ${path}` : "") +
      "; duplicate keys are rejected before canonicalization");
    this.name = "DuplicateJsonKeyError";
    this.code = DUPLICATE_KEYS_CODE;
    this.key = key;
    this.path = path;
  }
}

/** True for the duplicate-key rejection, from any copy of this rule. */
export function isDuplicateJsonKeyError(err) {
  return err instanceof DuplicateJsonKeyError || err?.code === DUPLICATE_KEYS_CODE;
}

/**
 * Parse JSON text, rejecting duplicate object keys at any depth.
 * Throws SyntaxError on malformed JSON (unchanged from JSON.parse)
 * and DuplicateJsonKeyError on duplicates in well-formed JSON.
 */
export function parseJsonStrict(text) {
  const value = JSON.parse(text); // malformed JSON: platform error, as before
  assertNoDuplicateKeys(text);
  return value;
}

/**
 * Scan already-valid JSON text and throw DuplicateJsonKeyError on the
 * first duplicate object key (any depth). Exported for receivers that
 * parse through a platform API they cannot replace; prefer
 * parseJsonStrict, which keeps the two steps in the right order.
 */
export function assertNoDuplicateKeys(text) {
  // Stack frames: { object: true, keys: Set, expectingKey, path } for
  // objects, { object: false, index, path } for arrays. `path` is the
  // dotted location of the container itself ("" at the root), used
  // only for the error report.
  const stack = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    const ch = text[i];
    if (ch === "{" || ch === "[") {
      const parent = stack[stack.length - 1];
      let path = "";
      if (parent?.object) path = parent.currentPath ?? "";
      else if (parent) path = `${parent.path}[${parent.index}]`;
      stack.push(ch === "{"
        ? { object: true, keys: new Set(), expectingKey: true, path, currentPath: path }
        : { object: false, index: 0, path });
      i++;
    } else if (ch === "}" || ch === "]") {
      stack.pop();
      i++;
    } else if (ch === ",") {
      const top = stack[stack.length - 1];
      if (top?.object) top.expectingKey = true;
      else if (top) top.index++;
      i++;
    } else if (ch === '"') {
      // Scan the string token (valid JSON: escapes are well-formed).
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const top = stack[stack.length - 1];
      if (top?.object && top.expectingKey) {
        const key = JSON.parse(text.slice(i, j + 1)); // decoded key
        if (top.keys.has(key)) {
          throw new DuplicateJsonKeyError(key, top.path ? `${top.path}.${key}` : key);
        }
        top.keys.add(key);
        top.expectingKey = false;
        top.currentPath = top.path ? `${top.path}.${key}` : key;
      }
      i = j + 1;
    } else {
      // Whitespace, ":", numbers, true/false/null: no keys hide here.
      // (A string *value* is handled above and never treated as a key:
      // expectingKey is false after the key, until the next comma.)
      i++;
    }
  }
}
