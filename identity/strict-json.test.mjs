#!/usr/bin/env node
// Strict JSON parser tests (identity/strict-json.mjs): duplicate
// object keys rejected at any depth before canonicalization
// (KNOWN-ISSUES #9), malformed JSON keeps the platform SyntaxError so
// existing malformed-JSON error codes are preserved.
//
//   node identity/strict-json.test.mjs
import assert from "node:assert/strict";
import {
  DUPLICATE_KEYS_CODE, DuplicateJsonKeyError, isDuplicateJsonKeyError,
  parseJsonStrict, assertNoDuplicateKeys,
} from "./strict-json.mjs";

let passed = 0, failed = 0;
function check(name, ok, detail = "") {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${ok || !detail ? "" : `  (${detail})`}`);
  ok ? passed++ : failed++;
}
const dupError = (text) => {
  try { parseJsonStrict(text); return null; }
  catch (err) { return err; }
};

// ---------- ordinary JSON parses exactly like JSON.parse ----------
check("scalars and empty containers",
  parseJsonStrict("null") === null && parseJsonStrict("true") === true &&
  parseJsonStrict("-0") === 0 && parseJsonStrict('"x"') === "x" &&
  JSON.stringify(parseJsonStrict("{}")) === "{}" &&
  JSON.stringify(parseJsonStrict("[]")) === "[]");
assert.deepEqual(
  parseJsonStrict(' {"a":1,"b":[true,null,{"c":"d"}],"e":{"f":{}}} '),
  { a: 1, b: [true, null, { c: "d" }], e: { f: {} } });
check("nested document without duplicates parses", true);
check("same key in sibling objects is not a duplicate",
  parseJsonStrict('{"a":{"x":1},"b":{"x":2}}').b.x === 2 &&
  parseJsonStrict('[{"x":1},{"x":2}]')[1].x === 2);
check("key-like text inside string values is not a key",
  parseJsonStrict('{"a":"{\\"a\\":1,\\"a\\":2}"}').a === '{"a":1,"a":2}' &&
  parseJsonStrict('{"a":"}","b":",{\\"a\\":1}"}').b === ',{"a":1}');
check("escaped quotes/backslashes in keys and values",
  parseJsonStrict('{"a\\"b":1,"c\\\\":2}')['a"b'] === 1);
check("__proto__ is an ordinary key (no prototype pollution, dup still caught)",
  parseJsonStrict('{"__proto__":1}').__proto__ === 1 &&
  isDuplicateJsonKeyError(dupError('{"__proto__":1,"__proto__":2}')));

// ---------- duplicates reject, at any depth ----------
for (const [name, text, key, path] of [
  ["top level", '{"a":1,"a":2}', "a", "a"],
  ["nested object", '{"a":{"b":1,"b":2}}', "b", "a.b"],
  ["object inside array", '{"a":[{"b":1},{"b":2,"b":3}]}', "b", "a[1].b"],
  ["deep nesting", '{"a":{"b":{"c":{"d":1,"d":2}}}}', "d", "a.b.c.d"],
  ["duplicate after nested value closes", '{"a":{"x":1},"a":2}', "a", "a"],
  ["duplicate after array value closes", '{"a":[1,{"x":1}],"a":2}', "a", "a"],
  ["escaped spelling of same key", '{"a":1,"\\u0061":2}', "a", "a"],
  ["escaped quote key", '{"a\\"b":1,"a\\u0022b":2}', 'a"b', 'a"b'],
  ["surrogate-pair key, escaped vs literal", '{"\\ud83d\\ude00":1,"\u{1F600}":2}', "\u{1F600}", "\u{1F600}"],
  ["empty-string key", '{"":1,"":2}', "", ""],
]) {
  const err = dupError(text);
  check(`duplicate rejected: ${name}`,
    err instanceof DuplicateJsonKeyError && err instanceof SyntaxError &&
    err.code === DUPLICATE_KEYS_CODE && err.code === "merchant-agent-protocol.validation.duplicate_keys" &&
    err.key === key && err.path === path && isDuplicateJsonKeyError(err),
    err ? `${err.name} key=${JSON.stringify(err.key)} path=${JSON.stringify(err.path)}` : "no throw");
}
check("first duplicate wins (document order)",
  dupError('{"a":1,"b":1,"b":2,"a":2}').key === "b");

// ---------- malformed JSON: platform SyntaxError, never duplicate_keys ----------
for (const text of ["", "{", '{"a":}', '{"a":1,}', "NaN", "{'a':1}", '{"a":1} trailing',
                    '{"a":1,"a":}', '{"a":1,"a":2', "[1,2", '"unterminated']) {
  const err = dupError(text);
  check(`malformed stays malformed: ${JSON.stringify(text)}`,
    err instanceof SyntaxError && !isDuplicateJsonKeyError(err) && err.code === undefined,
    err ? `${err.name} code=${err.code}` : "no throw");
}

// ---------- depth / size behaviour ----------
{
  const depth = 2000;
  const ok = "[".repeat(depth) + '{"a":1}' + "]".repeat(depth);
  const dup = "[".repeat(depth) + '{"a":1,"a":2}' + "]".repeat(depth);
  check("2000-deep nesting: clean parses, duplicate still caught (iterative scan)",
    Array.isArray(parseJsonStrict(ok)) && isDuplicateJsonKeyError(dupError(dup)));
}
check("assertNoDuplicateKeys alone scans valid text",
  (() => { assertNoDuplicateKeys('{"a":{"b":1}}'); return true; })() &&
  (() => { try { assertNoDuplicateKeys('{"a":1,"a":2}'); return false; }
           catch (err) { return isDuplicateJsonKeyError(err); } })());
check("isDuplicateJsonKeyError recognises foreign copies by code, rejects others",
  isDuplicateJsonKeyError(Object.assign(new SyntaxError("x"), { code: DUPLICATE_KEYS_CODE })) &&
  !isDuplicateJsonKeyError(new SyntaxError("x")) && !isDuplicateJsonKeyError(null) &&
  !isDuplicateJsonKeyError(undefined));

console.log(`\n${passed} passed, ${failed} failed (identity/strict-json).`);
process.exit(failed ? 1 : 0);
