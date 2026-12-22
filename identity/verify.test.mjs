#!/usr/bin/env node
// Parity/conformance test for the shared strict verifier
// (identity/verify.mjs, spec/CANONICALIZATION.md §2.1): fresh
// Ed25519/ES256/RS256 keys sign documents that must verify through
// verifySignature + verifyDocument, and every mislabelled, padded,
// DER/PSS-encoded, weak-key, wrong-curve, duplicate-key, or
// status-policy-violating variant must be refused. Ends with a minimal
// registry integration: ES256- and RS256-signed discovery documents
// earn listings (stub conformance validator; the signature gate is the
// real registry code), an algorithm-mismatched one does not.
//
//   node identity/verify.test.mjs
import { constants, generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonical, verifyDocument, verifySignature, verifyWithSigningKey } from "./verify.mjs";
import { createRegistry } from "../registry/server.mjs";

let passed = 0, failed = 0;
function check(name, ok, detail = "") {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  ok ? passed++ : failed++;
}

// --- fresh keys, published encodings per §2.1 -------------------------------
function makeKey(algorithm, key_id) {
  const { privateKey, publicKey } =
    algorithm === "Ed25519" ? generateKeyPairSync("ed25519")
    : algorithm === "ES256" ? generateKeyPairSync("ec", { namedCurve: "P-256" })
    : generateKeyPairSync("rsa", { modulusLength: 2048 });
  const public_key = algorithm === "Ed25519"
    ? publicKey.export({ format: "jwk" }).x
    : publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  return { algorithm, key_id, privateKey, public_key,
           entry: { key_id, algorithm, public_key, status: "active" } };
}
const ed = makeKey("Ed25519", "ed-1");
const es = makeKey("ES256", "es-1");
const rs = makeKey("RS256", "rs-1");
const all = [ed, es, rs];

function signBytes(key, bytes, overrides = {}) {
  const raw = key.algorithm === "Ed25519" ? sign(null, bytes, key.privateKey)
    : key.algorithm === "ES256"
      ? sign("sha256", bytes, { key: key.privateKey, dsaEncoding: "ieee-p1363", ...overrides })
      : sign("sha256", bytes, { key: key.privateKey, padding: constants.RSA_PKCS1_PADDING, ...overrides });
  return raw.toString("base64url");
}
function signDoc(key, doc, signed_at = "2026-12-20T00:00:00.000Z") {
  const { signature: _prior, ...unsigned } = doc;
  return { ...unsigned, signature: {
    algorithm: key.algorithm, key_id: key.key_id,
    value: signBytes(key, Buffer.from(canonical(unsigned), "utf8")), signed_at } };
}
const baseDoc = () => ({ type: "merchant-agent-protocol.test", executed_at: "2026-12-20T00:00:00.000Z", amount_minor: 4500, nested: { b: 2, a: [1, "x"] } });

// Canonical copy agrees with the §1 example shape (sorted, no whitespace).
check("canonical sorts keys recursively, no whitespace",
  canonical({ b: 1, a: { d: 4, c: 3 } }) === '{"a":{"c":3,"d":4},"b":1}');

// --- happy path: all three algorithms, both entry points -------------------
for (const key of all) {
  const doc = signDoc(key, baseDoc());
  check(`${key.algorithm} document verifies via verifyDocument`,
    verifyDocument(doc, all.map((k) => k.entry)) === true);
  const { signature, ...unsigned } = doc;
  check(`${key.algorithm} signature verifies via verifySignature`,
    verifySignature(key.algorithm, key.public_key,
      Buffer.from(canonical(unsigned), "utf8"), signature.value) === true);
  check(`${key.algorithm} tampered document rejected`,
    verifyDocument({ ...doc, amount_minor: 4501 }, [key.entry]) === false);
  check(`${key.algorithm} signature over other bytes rejected`,
    verifySignature(key.algorithm, key.public_key,
      Buffer.from("other", "utf8"), signature.value) === false);
}
check("ES256 public_key is 91-byte SPKI (122 chars)", es.public_key.length === 122);
check("RS256 public_key is >=294-byte SPKI (>=392 chars)", rs.public_key.length >= 392);
check("Ed25519 public_key is raw 32 bytes (43 chars)", ed.public_key.length === 43);

// --- algorithm binding / candidate selection -------------------------------
const esDoc = signDoc(es, baseDoc());
check("signature algorithm != key algorithm rejected (ES256 sig, Ed25519 entry)",
  verifyDocument(esDoc, [{ ...es.entry, algorithm: "Ed25519" }]) === false);
check("relabeled signature algorithm rejected (ES256 sig as RS256)",
  verifyDocument({ ...esDoc, signature: { ...esDoc.signature, algorithm: "RS256" } },
    [{ ...es.entry, algorithm: "RS256" }]) === false);
check("'none' algorithm refused",
  verifyDocument({ ...esDoc, signature: { ...esDoc.signature, algorithm: "none" } },
    [es.entry]) === false);
check("unknown algorithm refused by verifySignature",
  verifySignature("HS256", es.public_key, Buffer.from("x"), esDoc.signature.value) === false);
check("unpublished key_id rejected", verifyDocument(esDoc, [ed.entry, rs.entry]) === false);
check("duplicate key_id rejected (identical entries)",
  verifyDocument(esDoc, [es.entry, es.entry]) === false);
check("duplicate key_id rejected even across algorithms",
  verifyDocument(esDoc, [es.entry, { ...ed.entry, key_id: es.key_id }]) === false);
check("missing signature rejected", verifyDocument(baseDoc(), [es.entry]) === false);
check("non-canonicalizable document rejected, not thrown",
  verifyDocument(signDoc(es, { ratio: 1 }), [es.entry]) === true &&
  verifyDocument({ ...signDoc(es, baseDoc()), ratio: 0.5 }, [es.entry]) === false);

// --- strict base64url --------------------------------------------------------
// Flip a must-be-zero trailing bit: decodes to the same bytes under a
// lenient decoder, but re-encoding does not reproduce the string.
const flipTrailingBit = (s) => {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  return s.slice(0, -1) + alphabet[alphabet.indexOf(s.at(-1)) ^ 1];
};
for (const key of all) {
  const doc = signDoc(key, baseDoc());
  check(`${key.algorithm} padded signature rejected`,
    verifyDocument({ ...doc, signature: { ...doc.signature, value: doc.signature.value + "=" } },
      [key.entry]) === false);
  check(`${key.algorithm} padded public_key rejected`,
    verifyDocument(doc, [{ ...key.entry, public_key: key.public_key + "=" }]) === false);
}
check("non-canonical trailing bits in signature rejected",
  verifyDocument({ ...esDoc, signature: { ...esDoc.signature, value: flipTrailingBit(esDoc.signature.value) } },
    [es.entry]) === false);
check("non-canonical trailing bits in Ed25519 public_key rejected",
  verifyDocument(signDoc(ed, baseDoc()),
    [{ ...ed.entry, public_key: flipTrailingBit(ed.public_key) }]) === false);
check("standard-base64 alphabet (+/) rejected",
  verifySignature("ES256", es.public_key, Buffer.from("x"),
    esDoc.signature.value.slice(0, -1) + "+") === false);

// --- encoding-specific rejections -------------------------------------------
const derSig = sign("sha256", Buffer.from(canonical(baseDoc()), "utf8"),
  { key: es.privateKey, dsaEncoding: "der" }).toString("base64url");
check("ES256 ASN.1 DER signature rejected (JOSE R||S only)",
  verifyDocument({ ...esDoc, signature: { ...esDoc.signature, value: derSig } },
    [es.entry]) === false);
const pssSig = sign("sha256", Buffer.from(canonical(baseDoc()), "utf8"),
  { key: rs.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }).toString("base64url");
check("RS256 PSS (PS256) signature rejected (PKCS#1 v1.5 only)",
  verifyDocument({ ...signDoc(rs, baseDoc()),
    signature: { algorithm: "RS256", key_id: rs.key_id, value: pssSig, signed_at: "2026-12-20T00:00:00.000Z" } },
    [rs.entry]) === false);
check("truncated ES256 signature rejected",
  verifySignature("ES256", es.public_key, Buffer.from(canonical(baseDoc()), "utf8"),
    Buffer.from(esDoc.signature.value, "base64url").subarray(0, 63).toString("base64url")) === false);

// P-384 key published as ES256: SPKI names the wrong curve.
const p384 = generateKeyPairSync("ec", { namedCurve: "P-384" });
const p384Pub = p384.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
const p384Sig = sign("sha256", Buffer.from(canonical(baseDoc()), "utf8"),
  { key: p384.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
check("P-384 SPKI rejected as ES256",
  verifyDocument({ ...baseDoc(), signature: { algorithm: "ES256", key_id: "p384-1",
      value: p384Sig, signed_at: "2026-12-20T00:00:00.000Z" } },
    [{ key_id: "p384-1", algorithm: "ES256", public_key: p384Pub, status: "active" }]) === false);

// 1024-bit RSA key published as RS256: modulus below the 2048 floor.
const weak = generateKeyPairSync("rsa", { modulusLength: 1024 });
const weakPub = weak.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
const weakSig = sign("sha256", Buffer.from(canonical(baseDoc()), "utf8"),
  { key: weak.privateKey, padding: constants.RSA_PKCS1_PADDING }).toString("base64url");
check("1024-bit RSA SPKI rejected as RS256",
  verifyDocument({ ...baseDoc(), signature: { algorithm: "RS256", key_id: "weak-1",
      value: weakSig, signed_at: "2026-12-20T00:00:00.000Z" } },
    [{ key_id: "weak-1", algorithm: "RS256", public_key: weakPub, status: "active" }]) === false);

// SPKI with trailing garbage must not round-trip.
const spkiTrailing = Buffer.concat([
  Buffer.from(es.public_key, "base64url"), Buffer.from([0])]).toString("base64url");
check("ES256 SPKI with trailing bytes rejected",
  verifyDocument(esDoc, [{ ...es.entry, public_key: spkiTrailing }]) === false);
// Ed25519 raw key of the wrong length, and an SPKI where raw is required.
check("Ed25519 public_key decoding to != 32 bytes rejected",
  verifyDocument(signDoc(ed, baseDoc()),
    [{ ...ed.entry, public_key: Buffer.alloc(31).toString("base64url") }]) === false);

// --- status policy ------------------------------------------------------------
const signedAt = "2026-12-20T00:00:00.000Z";
const withStatus = (status, extra = {}) => [{ ...es.entry, status, ...extra }];
check("live doc under retiring key rejected",
  verifyDocument(esDoc, withStatus("retiring")) === false);
check("live doc under pending key rejected",
  verifyDocument(esDoc, withStatus("pending")) === false);
check("live doc under unknown-status key rejected",
  verifyDocument(esDoc, withStatus("suspended")) === false);
check("missing status counts as active by default (adapter policy)",
  verifyDocument(esDoc, [{ key_id: es.key_id, algorithm: "ES256", public_key: es.public_key }]) === true);
check("missing status rejected with requireExplicitStatus (registry policy)",
  verifyDocument(esDoc, [{ key_id: es.key_id, algorithm: "ES256", public_key: es.public_key }],
    { requireExplicitStatus: true }) === false);
check("archival doc under retiring key within valid_until verifies",
  verifyDocument(esDoc, withStatus("retiring", { valid_until: "2026-12-31T00:00:00.000Z" }),
    { archival: true }) === true);
check("archival doc under retired key after valid_until rejected",
  verifyDocument(esDoc, withStatus("retired", { valid_until: "2026-12-19T00:00:00.000Z" }),
    { archival: true }) === false);
check("archival doc under revoked key signed before revoked_at verifies",
  verifyDocument(esDoc, withStatus("revoked", { revoked_at: "2026-12-21T00:00:00.000Z" }),
    { archival: true }) === true);
check("archival doc under revoked key signed at/after revoked_at rejected",
  verifyDocument(esDoc, withStatus("revoked", { revoked_at: signedAt }),
    { archival: true }) === false);
check("revoked key without revoked_at verifies nothing",
  verifyDocument(esDoc, withStatus("revoked"), { archival: true }) === false);
check("archival doc under pending key rejected",
  verifyDocument(esDoc, withStatus("pending"), { archival: true }) === false);

// --- conformance signature vectors (cross-implementation parity) ------------
// The same 17 cases the TS/Python SDKs are checked against
// (conformance/signature-vectors.mjs) must decide identically here.
const vectors = JSON.parse(readFileSync(
  new URL("../conformance/vectors/signatures.json", import.meta.url), "utf8"));
for (const c of vectors.cases) {
  check(`signature vector ${c.name} -> ${c.valid}`,
    verifyDocument(c.document, [c.signing_key]) === c.valid);
}

// --- presented agent/principal keys (verifyWithSigningKey) -------------------
// Same three algorithms/encodings as business keys; signature key_id AND
// algorithm bind to the presented entry, presented status must be active.
for (const key of all) {
  const doc = signDoc(key, baseDoc());
  check(`${key.algorithm} presented agent key verifies`,
    verifyWithSigningKey(doc, key.entry) === true);
  check(`${key.algorithm} presented key without status verifies`,
    verifyWithSigningKey(doc, { key_id: key.key_id, algorithm: key.algorithm,
      public_key: key.public_key }) === true);
  check(`${key.algorithm} key_id mismatch refused even though signature verifies`,
    verifyWithSigningKey(doc, { ...key.entry, key_id: "other-key" }) === false);
  const other = all.find((k) => k.algorithm !== key.algorithm);
  check(`${key.algorithm} signature under ${other.algorithm}-labeled presented key refused`,
    verifyWithSigningKey(doc, { ...key.entry, algorithm: other.algorithm }) === false);
  check(`${key.algorithm} signature relabeled ${other.algorithm} refused`,
    verifyWithSigningKey({ ...doc, signature: { ...doc.signature, algorithm: other.algorithm } },
      key.entry) === false);
  for (const status of ["pending", "retiring", "retired", "revoked", "suspended"]) {
    check(`${key.algorithm} presented key with status ${status} refused live`,
      verifyWithSigningKey(doc, { ...key.entry, status }) === false);
  }
}
check("presented key: DER-form ES256 signature refused",
  verifyWithSigningKey({ ...esDoc, signature: { ...esDoc.signature, value: derSig } },
    es.entry) === false);
check("presented key: PSS-as-RS256 signature refused",
  verifyWithSigningKey({ ...signDoc(rs, baseDoc()),
    signature: { algorithm: "RS256", key_id: rs.key_id, value: pssSig,
      signed_at: "2026-12-20T00:00:00.000Z" } }, rs.entry) === false);
check("presented key: malformed entries refused, not thrown",
  verifyWithSigningKey(esDoc, null) === false &&
  verifyWithSigningKey(esDoc, { algorithm: "ES256", public_key: es.public_key }) === false &&
  verifyWithSigningKey(esDoc, { key_id: es.key_id, algorithm: "none",
    public_key: es.public_key }) === false);
// The conformance signature vectors decide identically as presented
// agent/principal keys (key_id/algorithm/encoding binding is the same).
for (const c of vectors.cases) {
  check(`signature vector as presented key ${c.name} -> ${c.valid}`,
    verifyWithSigningKey(c.document, c.signing_key) === c.valid);
}

// --- registry integration (minimal) ------------------------------------------
// A stub validator stands in for conformance/validate.mjs (which already
// verifies all three algorithms); what is under test is the registry's
// own discovery-signature gate now accepting ES256/RS256 signers.
const tmp = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-verify-test-"));
const stubValidator = join(tmp, "validator.mjs");
writeFileSync(stubValidator,
  `console.log(JSON.stringify({ passed: 1, total: 1, achieved: "L1", results: [] }));\n`);
let servedDiscovery = null;
const business = createServer((req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify(req.url.startsWith("/.well-known/") ? servedDiscovery
    : { capabilities: [] }));
});
await new Promise((r) => business.listen(0, "127.0.0.1", r));
const businessBase = `http://127.0.0.1:${business.address().port}`;
const registry = createRegistry({
  allowLocalBaseUrls: true, seedFile: "none", validatorPath: stubValidator,
});
await new Promise((r) => registry.server.listen(0, "127.0.0.1", r));
const registryBase = `http://127.0.0.1:${registry.server.address().port}`;

async function submit(domain, discovery) {
  servedDiscovery = discovery;
  const res = await fetch(`${registryBase}/listings`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ domain, base_url: businessBase }),
  });
  return { status: res.status, json: await res.json() };
}
function discoveryFor(key, domain, entryOverrides = {}) {
  return signDoc(key, {
    business: { domain, display_name: "Parity Test Co" },
    endpoints: { capabilities: `${businessBase}/capabilities`, actions: `${businessBase}/actions` },
    signing_keys: [{ ...key.entry, ...entryOverrides }],
  });
}
try {
  const esListing = await submit("es256.example.com", discoveryFor(es, "es256.example.com"));
  check("registry lists an ES256-signed discovery document",
    esListing.status === 201 && esListing.json.status === "verified",
    `HTTP ${esListing.status} ${esListing.json.error ?? ""}`);
  const rsListing = await submit("rs256.example.com", discoveryFor(rs, "rs256.example.com"));
  check("registry lists an RS256-signed discovery document",
    rsListing.status === 201 && rsListing.json.status === "verified",
    `HTTP ${rsListing.status} ${rsListing.json.error ?? ""}`);
  const mismatched = await submit("mismatch.example.com",
    discoveryFor(es, "mismatch.example.com", { algorithm: "Ed25519" }));
  check("registry refuses algorithm-mismatched discovery signature",
    mismatched.status === 422 && mismatched.json.error === "discovery_signature_invalid",
    `HTTP ${mismatched.status} ${mismatched.json.error ?? ""}`);
  const noStatus = await submit("nostatus.example.com",
    discoveryFor(es, "nostatus.example.com", { status: undefined }));
  check("registry refuses discovery signer without explicit active status",
    noStatus.status === 422 && noStatus.json.error === "discovery_signature_invalid",
    `HTTP ${noStatus.status} ${noStatus.json.error ?? ""}`);
} finally {
  registry.server.close();
  business.close();
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\nidentity/verify: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
