// SDK end-to-end test against the reference business server.
//   node test/sdk.test.ts        (or: npm test)
// Spawns reference/typescript/src/server.ts on a random local port, drives
// the full lifecycle through BapClient, and checks negative cases
// (tampered quote, wrong-hash approval). Zero dependencies.
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  BapClient,
  BapVerificationError,
  canonicalize,
  commitmentHash,
  generateKeyPair,
  isKeyUsableForDocument,
  keyPolicyViolation,
  sign,
  verify,
} from "../src/index.ts";
import type { SigningKey } from "../src/index.ts";

let passed = 0;
function assert(cond: boolean, message: string): void {
  if (!cond) throw new Error(`assertion failed: ${message}`);
  passed++;
  console.log(`  PASS  ${message}`);
}

async function waitForHealth(base: string): Promise<void> {
  for (let i = 0; i < 100; i++) {
    try {
      const res = await fetch(`${base}/health`);
      if (res.ok) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("reference server did not start");
}

function unitChecks(): void {
  console.log("Unit: canonicalization, hashing, signing");
  // Normative test vector (spec/CANONICALIZATION.md §1/§3).
  const fragment = {
    quote_id: "11111111-1111-4111-8111-111111111111",
    capability_id: "appointment.reserve",
    status: "quoted",
    price: { amount_minor: 4500, currency: "USD" },
    parameters: { party_size: 1, service_id: "haircut", starts_at: "2030-01-01T10:00:00.000Z" },
    expires_at: "2030-01-01T10:05:00.000Z",
  };
  assert(
    canonicalize(fragment) ===
      '{"capability_id":"appointment.reserve","expires_at":"2030-01-01T10:05:00.000Z","parameters":{"party_size":1,"service_id":"haircut","starts_at":"2030-01-01T10:00:00.000Z"},"price":{"amount_minor":4500,"currency":"USD"},"quote_id":"11111111-1111-4111-8111-111111111111","status":"quoted"}',
    "canonicalize matches the spec example byte-for-byte",
  );
  assert(
    commitmentHash(fragment).value === "0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8",
    "commitmentHash matches the normative test vector",
  );
  const key = generateKeyPair("sdk-test-1");
  const doc = sign({ hello: "world", n: 42 }, key);
  assert(verify(doc, key.public_key), "sign/verify round-trip (Ed25519)");
  assert(!verify({ ...doc, n: 43 }, key.public_key), "tampered document fails verification");
}

function keyPolicyChecks(): void {
  console.log("Unit: signing-key status policy (no server)");
  const base: SigningKey = {
    key_id: "biz-2026-01",
    algorithm: "Ed25519",
    public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    status: "active",
  };
  const signedAt = "2026-06-01T00:00:00.000Z";
  const usable = (key: SigningKey, kind: "discovery" | "quote" | "receipt" | "lifecycle", at = signedAt) =>
    isKeyUsableForDocument(key, at, kind);

  assert(usable(base, "discovery") && usable(base, "quote") && usable(base, "receipt"),
    "active key verifies live and archival documents");
  const pending = { ...base, status: "pending" as const };
  assert(!usable(pending, "discovery") && !usable(pending, "quote") &&
    !usable(pending, "receipt") && !usable(pending, "lifecycle"),
    "pending key verifies nothing");
  for (const status of ["retiring", "retired"] as const) {
    const key = { ...base, status, valid_until: "2026-06-01T00:00:00.000Z" };
    assert(!usable(key, "discovery") && !usable(key, "quote"),
      `${status} key must not sign live discovery/quote`);
    assert(usable(key, "receipt") && usable(key, "lifecycle"),
      `${status} key verifies archival docs signed at valid_until`);
    assert(!usable(key, "receipt", "2026-06-01T00:00:01.000Z"),
      `${status} key rejects archival docs signed after valid_until`);
    assert(usable({ ...base, status }, "receipt", "2030-01-01T00:00:00.000Z"),
      `${status} key without valid_until verifies archival docs`);
  }
  const revoked = {
    ...base,
    status: "revoked" as const,
    revoked_at: "2026-06-02T00:00:00.000Z",
    revocation_reason: "compromise" as const,
  };
  assert(!usable(revoked, "discovery") && !usable(revoked, "quote"),
    "revoked key must not sign live discovery/quote");
  assert(usable(revoked, "receipt") && usable(revoked, "lifecycle"),
    "revoked key verifies archival docs signed before revoked_at");
  assert(!usable(revoked, "receipt", "2026-06-02T00:00:00.000Z") &&
    !usable(revoked, "receipt", "2026-06-03T00:00:00.000Z"),
    "revoked key rejects archival docs signed at/after revoked_at");
  assert(!usable({ ...base, status: "revoked" as const }, "receipt"),
    "revoked key without revoked_at verifies nothing");
  assert(!isKeyUsableForDocument(revoked, undefined, "receipt"),
    "revoked key rejects archival docs with no signed_at");
  assert(keyPolicyViolation(pending, signedAt, "quote")?.includes("pending") ?? false,
    "keyPolicyViolation explains the rejection");
}

async function lifecycle(base: string): Promise<void> {
  console.log("Lifecycle: BapClient against the reference server");
  const client = new BapClient({ baseUrl: base });

  const discovery = await client.discover();
  assert(discovery.business.domain.length > 0, `discover: verified discovery for ${discovery.business.legal_name}`);
  assert(discovery.conformance_level === "L4", "discover: conformance level L4");

  const capabilities = await client.capabilities();
  const capability = capabilities.find((c) => c.action_type === "reserve") ?? capabilities[0];
  assert(Boolean(capability?.input_schema), `capabilities: typed capability ${capability.capability_id}`);

  const startsAt = new Date(Date.now() + (7 + Math.random() * 30) * 86400_000).toISOString();
  const quote = await client.quote(capability.capability_id, {
    service_id: "haircut",
    starts_at: startsAt,
    party_size: 1,
  });
  assert(quote.price.amount_minor === 4500, "quote: signed, hash-verified, price 4500 USD minor units");

  // Negative: approving a hash other than the quoted commitment must refuse.
  let refused = false;
  try {
    await client.approve({
      quote,
      commitmentHash: { algorithm: "sha-256", value: "0".repeat(64) },
      approver: { type: "user", pseudonymous_id: "user_sdk_test", platform: "sdk-test" },
    });
  } catch (err) {
    refused = err instanceof BapVerificationError;
  }
  assert(refused, "approve: wrong commitment hash is refused locally (no auto-approve)");

  // Negative: a tampered quote must fail verification before approval.
  const tampered = { ...quote, price: { amount_minor: 1, currency: "USD" } };
  let tamperRefused = false;
  try {
    await client.verifyQuote(tampered);
  } catch (err) {
    tamperRefused = err instanceof BapVerificationError;
  }
  assert(tamperRefused, "verifyQuote: tampered price fails signature/hash verification");

  const approval = await client.approve({
    quote,
    commitmentHash: quote.commitment_hash,
    approver: { type: "user", pseudonymous_id: "user_sdk_test", platform: "sdk-test" },
    purpose: "Reserve appointment",
    paymentAuthorization: {
      authorization_id: `auth_${Date.now()}`,
      method: "card_wallet",
      provider: "sdk-test-wallet",
      token_reference: "tok_sdk_test_only",
      amount_cap: quote.price,
      status: "authorized",
    },
  });
  assert(approval.single_use === true, "approve: single-use approval recorded, bound to commitment hash");

  const idempotencyKey = `exec_sdk_${Date.now()}`;
  const receipt = await client.execute({
    quoteId: quote.quote_id,
    approvalId: approval.approval_id,
    idempotencyKey,
    expectedCommitmentHash: quote.commitment_hash,
  });
  assert(receipt.status === "completed", `execute: signed receipt ${receipt.receipt_id} completed`);

  const replay = await client.execute({
    quoteId: quote.quote_id,
    approvalId: approval.approval_id,
    idempotencyKey,
    expectedCommitmentHash: quote.commitment_hash,
  });
  assert(replay.receipt_id === receipt.receipt_id, "execute: idempotent replay returns the same receipt");

  const fetched = await client.receipt(receipt.receipt_id);
  assert(fetched.receipt_id === receipt.receipt_id, "receipt: fetched by ID, signature verified");

  const status = await client.status(receipt.receipt_id);
  assert(
    status.status === "completed" && (status.lifecycle_events?.length ?? 0) >= 4,
    `status: completed with ${status.lifecycle_events?.length} lifecycle events`,
  );

  const cancellation = await client.cancel(receipt.receipt_id);
  assert(cancellation.status === "cancelled", "cancel: signed cancellation receipt");
  const cancelReplay = await client.cancel(receipt.receipt_id);
  assert(cancelReplay.receipt_id === cancellation.receipt_id, "cancel: idempotent replay");
  const after = await client.status(receipt.receipt_id);
  assert(after.status === "cancelled", "status: reflects cancellation");
}

async function main(): Promise<void> {
  unitChecks();
  keyPolicyChecks();
  const port = 20000 + Math.floor(Math.random() * 20000);
  const base = `http://127.0.0.1:${port}`;
  const serverPath = fileURLToPath(new URL("../../../reference/typescript/src/server.ts", import.meta.url));
  const server: ChildProcess = spawn(process.execPath, [serverPath], {
    env: { ...process.env, PORT: String(port) },
    stdio: "ignore",
  });
  try {
    await waitForHealth(base);
    await lifecycle(base);
  } finally {
    server.kill();
  }
  console.log(`\nAll ${passed} checks passed — SDK drives the BAP lifecycle end-to-end.`);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
