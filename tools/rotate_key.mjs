#!/usr/bin/env node
// Merchant Agent Protocol signing-key rotation / revocation for key files (docs/KEY-CUSTODY.md).
//
//   node tools/rotate_key.mjs --file ~/.merchant-agent-protocol-keys/business.json --new-key-id acme-2026-2
//   node tools/rotate_key.mjs --file ~/.merchant-agent-protocol-keys/business.json --revoke acme-2026-1 --reason compromise
//   node tools/rotate_key.mjs --file ~/.merchant-agent-protocol-keys/gateway.json --tenant acme.example.com --new-key-id acme-gateway-2
//
// Rotation: old active -> retiring (valid_until=now, public key retained so
// old receipts still verify), fresh key -> active. Revocation: key ->
// revoked with revoked_at/reason and private material REMOVED from the file;
// if it was active a replacement is generated first so discovery stays
// signable by a different key (spec/TRUST-AND-IDENTITY.md §1.3).
// Restart/reload the service afterwards; discovery then publishes all keys.
import { chmodSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { createPublicKey, generateKeyPairSync } from "node:crypto";

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const file = opt("--file"), tenant = opt("--tenant"), newKeyId = opt("--new-key-id");
const revokeId = opt("--revoke"), reason = opt("--reason") ?? "compromise";
if (!file || (!newKeyId && !revokeId)) {
  console.error("usage: rotate_key.mjs --file <keyfile> (--new-key-id <id> | --revoke <key_id> [--reason compromise|loss|superseded|cessation]) [--tenant <domain>]");
  process.exit(2);
}
if (!["compromise", "loss", "superseded", "cessation"].includes(reason)) { console.error(`invalid --reason ${reason}`); process.exit(2); }

const data = JSON.parse(readFileSync(file, "utf8"));
const bucket = tenant ? data.tenants?.[tenant] : data;
if (!bucket?.keys?.length) { console.error(tenant ? `no keys for tenant ${tenant}` : "key file has no keys[]"); process.exit(1); }
const keys = bucket.keys;
const now = new Date().toISOString();
const active = keys.find((k) => k.status === "active");

function freshKey(keyId) {
  if (keys.some((k) => k.key_id === keyId)) { console.error(`key_id ${keyId} already exists`); process.exit(1); }
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { key_id: keyId, algorithm: "Ed25519", status: "active",
    public_key: publicKey.export({ format: "jwk" }).x,
    private_key_pem: privateKey.export({ format: "pem", type: "pkcs8" }), valid_from: now };
}

if (revokeId) {
  const target = keys.find((k) => k.key_id === revokeId);
  if (!target) { console.error(`unknown key_id ${revokeId}`); process.exit(1); }
  if (target.status === "revoked") { console.error(`${revokeId} already revoked`); process.exit(1); }
  if (target.status === "active") {
    const replacement = freshKey(newKeyId ?? `${revokeId}-replacement-${keys.length + 1}`);
    keys.push(replacement);
    console.log(`replacement active key: ${replacement.key_id}`);
  }
  target.status = "revoked"; target.revoked_at = now; target.revocation_reason = reason;
  target.valid_until = now; delete target.private_key_pem;
  console.log(`revoked ${revokeId} (${reason}) at ${now}; private material removed from key file`);
} else {
  if (!active) { console.error("no active key to rotate from"); process.exit(1); }
  active.status = "retiring"; active.valid_until = now;
  delete active.private_key_pem; // verify-only from here; keep public key for old receipts
  keys.push(freshKey(newKeyId));
  console.log(`rotated ${active.key_id} (retiring, verify-only) -> ${newKeyId} (active)`);
}
const tmp = `${file}.tmp-${process.pid}`;
writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
renameSync(tmp, file); chmodSync(file, 0o600);
console.log(`updated ${file} (mode ${(statSync(file).mode & 0o777).toString(8)}); restart the service to publish the new key set`);
