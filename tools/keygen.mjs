#!/usr/bin/env node
// merchant-agent-protocol keygen — first signing key for a new business (Draft 0.1).
//
//   node tools/keygen.mjs --key-id brightnest-2026-01 --out ~/.merchant-agent-protocol-keys/brightnest.json
//   node tools/keygen.mjs --key-id brightnest-2026-01 --out keys.json --manifest manifest.json
//   --replace   explicitly replace a published key_id in the manifest
//               (e.g. a template's example key); without it keygen
//               refuses, because replacing a live key is rotation.
//
// Why this exists (pilot simulation, Loop 14): the manifest needs a real
// Ed25519 public_key before it compiles to a signable discovery, the
// compiler never holds private keys, and rotate_key.mjs only works on a
// key file that already exists — so a new partner had no supported way
// to create the first key or get its public half into the manifest.
//
// Writes the key file ({"keys":[{key_id,algorithm,public_key,
// private_key_pem,status,valid_from,valid_until}]}, mode 0600, refuses
// to overwrite) and, with --manifest, inserts/replaces that key_id in
// the manifest's signing_keys (public half only — private material
// never enters a manifest). Keep the key file in a secret manager /
// outside the repo; rotate later with tools/rotate_key.mjs.
// Exit 0 ok, 1 error, 2 usage.
import { chmodSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { pathToFileURL } from "node:url";

export function generateKeyFile(keyId, now = new Date()) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const entry = {
    key_id: keyId,
    algorithm: "Ed25519",
    public_key: publicKey.export({ format: "jwk" }).x,
    private_key_pem: privateKey.export({ format: "pem", type: "pkcs8" }),
    status: "active",
    valid_from: now.toISOString(),
    valid_until: new Date(now.getTime() + 365 * 86400000).toISOString(),
  };
  return { keys: [entry] };
}

/** Public half of a key-file entry, as published in manifest/discovery. */
export function publicEntry(entry) {
  const { private_key_pem, ...pub } = entry;
  return { ...pub, use: "discovery" };
}

const KEY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function main(argv) {
  const opt = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
  const keyId = opt("--key-id"), out = opt("--out"), manifestPath = opt("--manifest");
  const replace = argv.includes("--replace");
  if (!keyId || !out || keyId.startsWith("--") || out.startsWith("--") ||
      (manifestPath !== undefined && manifestPath.startsWith("--"))) {
    console.error("usage: keygen.mjs --key-id <id> --out <keys.json> [--manifest <manifest.json>] [--replace]");
    return 2;
  }
  if (!KEY_ID_RE.test(keyId)) {
    console.error(`error: --key-id ${JSON.stringify(keyId)} must match ${KEY_ID_RE} (it is published in discovery)`);
    return 2;
  }
  if (manifestPath && resolve(manifestPath) === resolve(out)) {
    console.error("error: --out and --manifest must be different files (private key file vs public manifest)");
    return 1;
  }
  let manifest;
  if (manifestPath) {
    try { manifest = JSON.parse(readFileSync(manifestPath, "utf8")); }
    catch (e) { console.error(`error: cannot read manifest: ${e.message}`); return 1; }
    if (!Array.isArray(manifest.signing_keys)) manifest.signing_keys = [];
    // Replacing a published key_id with a different key is rotation,
    // not first-key creation: it silently unpublishes the old key
    // while its validity window may still be open. Use rotate_key.mjs.
    const existing = manifest.signing_keys.find((k) => k.key_id === keyId);
    if (existing && !replace) {
      console.error(`error: manifest already publishes key_id ${keyId}; refusing to replace it silently ` +
        `(live-key rotation is tools/rotate_key.mjs, with overlap; pass --replace only for a template/example key)`);
      return 1;
    }
  }
  const keyFile = generateKeyFile(keyId);
  try {
    // flag "wx" = O_CREAT|O_EXCL: refuses existing files AND dangling
    // symlinks (existsSync follows links and misses dangling ones, so
    // the private key would be written to the link target), and closes
    // the check-then-write race.
    writeFileSync(out, JSON.stringify(keyFile, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  } catch (e) {
    console.error(e.code === "EEXIST"
      ? `error: ${out} already exists; refusing to overwrite a key file (rotate with tools/rotate_key.mjs)`
      : `error: cannot write key file ${out}: ${e.message}`);
    return 1;
  }
  chmodSync(out, 0o600);
  console.log(`wrote ${out} (mode 600): active Ed25519 key ${keyId}`);
  console.log(`public_key: ${keyFile.keys[0].public_key}`);
  if (manifest) {
    const othersActive = manifest.signing_keys.filter((k) => k.status === "active" && k.key_id !== keyId);
    const idx = manifest.signing_keys.findIndex((k) => k.key_id === keyId);
    if (idx >= 0) manifest.signing_keys[idx] = publicEntry(keyFile.keys[0]);
    else manifest.signing_keys.push(publicEntry(keyFile.keys[0]));
    try {
      writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");
    } catch (e) {
      // Key file exists and will not be overwritten on re-run; say how
      // to recover instead of leaving an orphaned, unpublished key.
      console.error(`error: key file written to ${out} but manifest update failed: ${e.message}`);
      console.error(`recover by adding the public_key above to ${manifestPath} signing_keys by hand; do not re-run keygen over ${out}`);
      return 1;
    }
    console.log(`updated ${manifestPath}: signing_keys now publishes ${keyId} (public half only)`);
    if (othersActive.length)
      console.log(`warning: manifest now has ${othersActive.length + 1} active keys ` +
        `(${[...othersActive.map((k) => k.key_id), keyId].join(", ")}); retire/rotate the old one deliberately (tools/rotate_key.mjs)`);
  } else {
    console.log("add the public_key to your manifest signing_keys (or re-run with --manifest)");
  }
  console.log("keep the key file out of the repo / in a secret manager; it signs discovery, quotes, and receipts");
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  process.exit(main(process.argv.slice(2)));
