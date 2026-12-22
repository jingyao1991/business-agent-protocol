#!/usr/bin/env node
// Tests for tools/keygen.mjs — first-key creation for a new partner.
// Run: node tools/keygen.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateKeyFile, publicEntry } from "./keygen.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0;
const check = (name, fn) => { fn(); passed++; console.log(`  PASS  ${name}`); };

check("generateKeyFile: one active Ed25519 key, 43-char public_key, PEM private", () => {
  const { keys } = generateKeyFile("acme-2026-01");
  assert.equal(keys.length, 1);
  assert.equal(keys[0].status, "active");
  assert.match(keys[0].public_key, /^[A-Za-z0-9_-]{43}$/);
  assert.match(keys[0].private_key_pem, /BEGIN PRIVATE KEY/);
  assert.ok(Date.parse(keys[0].valid_until) > Date.parse(keys[0].valid_from));
});
check("publicEntry never carries private material", () => {
  const pub = publicEntry(generateKeyFile("acme-2026-01").keys[0]);
  assert.equal("private_key_pem" in pub, false);
  assert.equal(pub.use, "discovery");
});
check("CLI: writes 0600 key file, updates manifest public half, refuses overwrite", () => {
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-keygen-"));
  const keysPath = join(dir, "keys.json"), manifestPath = join(dir, "manifest.json");
  writeFileSync(manifestPath, JSON.stringify({ signing_keys: [] }));
  execFileSync("node", [join(root, "tools/keygen.mjs"),
    "--key-id", "acme-2026-01", "--out", keysPath, "--manifest", manifestPath], { stdio: "pipe" });
  assert.equal(statSync(keysPath).mode & 0o777, 0o600);
  const keys = JSON.parse(readFileSync(keysPath, "utf8")).keys;
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  assert.equal(manifest.signing_keys.length, 1);
  assert.equal(manifest.signing_keys[0].public_key, keys[0].public_key);
  assert.equal(JSON.stringify(manifest).includes("PRIVATE KEY"), false);
  assert.throws(() => execFileSync("node", [join(root, "tools/keygen.mjs"),
    "--key-id", "acme-2026-02", "--out", keysPath], { stdio: "pipe" }), /already exists|Command failed/);
});
check("CLI: dangling symlink --out refused, target not created (cycle-14)", () => {
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-keygen-"));
  symlinkSync(join(dir, "victim.txt"), join(dir, "keys.json"));
  assert.throws(() => execFileSync("node", [join(root, "tools/keygen.mjs"),
    "--key-id", "acme-2026-01", "--out", join(dir, "keys.json")], { stdio: "pipe" }));
  assert.equal(existsSync(join(dir, "victim.txt")), false);
});
check("CLI: flag-as-value and bad key-id are usage errors; same out/manifest refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-keygen-"));
  for (const args of [
    ["--key-id", "--out", join(dir, "k.json")],
    ["--key-id", "bad id!", "--out", join(dir, "k.json")],
    ["--key-id", "acme-1", "--out", join(dir, "k.json"), "--manifest", join(dir, "k.json")],
    ["--key-id", "acme-1", "--out", join(dir, "no-dir", "k.json")],
  ]) assert.throws(() => execFileSync("node", [join(root, "tools/keygen.mjs"), ...args], { stdio: "pipe" }), undefined, args.join(" "));
  assert.equal(existsSync(join(dir, "k.json")), false);
});
check("CLI: replacing a published key_id refused (rotation, not keygen)", () => {
  const dir = mkdtempSync(join(tmpdir(), "merchant-agent-protocol-keygen-"));
  const manifestPath = join(dir, "manifest.json");
  writeFileSync(manifestPath, JSON.stringify({ signing_keys: [{ key_id: "acme-2026-01", status: "active" }] }));
  assert.throws(() => execFileSync("node", [join(root, "tools/keygen.mjs"),
    "--key-id", "acme-2026-01", "--out", join(dir, "keys.json"), "--manifest", manifestPath], { stdio: "pipe" }));
  assert.equal(existsSync(join(dir, "keys.json")), false);
});

console.log(`\nAll ${passed} keygen checks passed.`);
