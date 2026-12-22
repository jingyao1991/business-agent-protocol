// Plain-Node smoke test for the compiled dist/ build (Node >= 18, no type
// stripping). Run via `npm run test:dist` (builds first). Imports the
// package the way a consumer would: through dist/index.js only.
import assert from "node:assert/strict";
import * as sdk from "../dist/index.js";

for (const name of [
  "MerchantAgentProtocolClient", "MerchantAgentProtocolError", "MerchantAgentProtocolVerificationError", "canonicalize",
  "commitmentHash", "capabilityHash", "generateKeyPair", "signingKey",
  "sign", "verify", "formatMoney", "approvalPreview",
  "simulatedPaymentAuthorization", "parseJsonStrict", "DuplicateJsonKeyError",
]) {
  assert.equal(typeof sdk[name], "function", `dist export ${name} missing`);
}

// Canonicalization + Ed25519 round-trip through the compiled code.
assert.equal(sdk.canonicalize({ b: 1, a: [true, null] }), '{"a":[true,null],"b":1}');
const key = sdk.generateKeyPair("smoke-key");
const signed = sdk.sign({ hello: "world", n: 42 }, key);
assert.equal(sdk.verify(signed, key.public_key), true);
assert.equal(sdk.verify({ ...signed, n: 43 }, key.public_key), false);
assert.equal(sdk.signingKey(key).status, "active");
assert.match(sdk.commitmentHash(signed).value, /^[0-9a-f]{64}$/);

// Strict JSON: duplicate keys reject at any depth (KNOWN-ISSUES #9).
assert.deepEqual(sdk.parseJsonStrict('{"a":{"b":1}}'), { a: { b: 1 } });
assert.throws(
  () => sdk.parseJsonStrict('{"a":1,"\\u0061":2}'),
  (err) => err instanceof sdk.DuplicateJsonKeyError && err.code === "merchant-agent-protocol.validation.duplicate_keys",
);

console.log("dist-smoke: ok (compiled dist imports and runs in plain Node)");
