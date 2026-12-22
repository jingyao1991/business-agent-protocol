// Reference Merchant Agent Protocol personal-agent client.
// Runs the full lifecycle end-to-end: discover -> capabilities -> quote ->
// approve (user approval bound to commitment hash) -> execute (idempotent)
// -> receipt, verifying every business signature along the way.
// Every object sent/received is shaped by the normative schemas in schemas/.
// Zero dependencies: Node.js builtins only (global fetch).
//
//   node src/client.ts http://127.0.0.1:8787
import { randomUUID } from "node:crypto";
import { commitmentHash, generateKeyPair, hashesEqual, parseJsonStrict, signDoc, signingKey, verifyDoc } from "./protocol.ts";

const base = (process.argv[2] ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const agentKey = generateKeyPair("reference-agent-1");
const pseudonymousId = `user_${randomUUID().slice(0, 8)}`; // never raw identity

async function call(method: string, path: string, body?: unknown): Promise<Record<string, unknown>> {
  const res = await fetch(base + path, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  // Strict: a business document with duplicate keys is refused
  // before any signature check reads it (KNOWN-ISSUES #9).
  const json = parseJsonStrict(await res.text()) as Record<string, unknown>;
  if (!res.ok) throw new Error(`${method} ${path} -> ${res.status}: ${JSON.stringify(json)}`);
  return json;
}

function assert(cond: boolean, message: string): void {
  if (!cond) throw new Error(`assertion failed: ${message}`);
  console.log(`  ✓ ${message}`);
}

async function main(): Promise<void> {
  console.log(`1. Discover ${base}/.well-known/merchant-agent-protocol.json`);
  const discovery = await call("GET", "/.well-known/merchant-agent-protocol.json");
  const business = discovery.business as Record<string, unknown>;
  // Verify against the whole published signing_keys set: the signer is
  // selected by signature.key_id, its algorithm must match, and any of
  // Ed25519/ES256/RS256 verifies (CANONICALIZATION §2.1) — never just
  // signing_keys[0] assumed Ed25519.
  const signingKeys = discovery.signing_keys as Array<{ key_id: string; algorithm: "Ed25519" | "ES256" | "RS256"; public_key: string; status?: string }>;
  assert(verifyDoc(discovery, signingKeys), `discovery document signature verifies (${String(business.legal_name)})`);
  const endpoints = discovery.endpoints as Record<string, string>;
  // Discovery endpoint URLs are canonical https URLs; against a local base we
  // use their pathnames. Action sub-routes live under endpoints.actions.
  const capabilitiesPath = new URL(endpoints.capabilities).pathname;
  const actionsPath = new URL(endpoints.actions).pathname.replace(/\/$/, "");

  console.log("2. List capabilities");
  const { capabilities } = (await call("GET", capabilitiesPath)) as { capabilities: Array<Record<string, unknown>> };
  const capability = capabilities.find((c) => c.action_type === "reserve") ?? capabilities[0];
  assert(
    Boolean(capability.input_schema),
    `capability ${String(capability.capability_id)} is typed (input/output schemas, approval=${String(capability.approval_requirement)})`,
  );

  console.log("3. Request a binding quote");
  const ext = ((capability.extensions ?? {}) as Record<string, unknown>)["io.github.jingyao1991.merchant-agent-protocol.reference"] as
    | Record<string, unknown>
    | undefined;
  const parameters = { ...((ext?.example_input ?? {}) as Record<string, unknown>) };
  // Pick a unique future slot so repeated demo runs don't collide on capacity.
  parameters.starts_at = new Date(Date.now() + (7 + Math.random() * 30) * 86400_000).toISOString();
  const quote = await call("POST", `${actionsPath}/quote`, { capability_id: capability.capability_id, parameters });
  assert(verifyDoc(quote, signingKeys), "quote signature verifies");
  assert(hashesEqual(quote.commitment_hash, commitmentHash(quote)), "commitment_hash = SHA-256 of canonical quote minus signature/commitment_hash");
  const price = quote.price as { amount_minor: number; currency: string };
  // Canonical cap: scope.max_amount and payment amount_cap must each
  // exactly equal quote.payment.amount_cap.
  const cap = (quote.payment as Record<string, unknown>).amount_cap as typeof price;
  const paymentPurpose =
    (quote.parameters as Record<string, unknown>)?.payment_plan === "deposit" ||
    (quote.payment as Record<string, unknown>).timing === "deposit_then_balance"
      ? "deposit"
      : "full_payment";
  console.log(`  quote ${String(quote.quote_id)}: ${price.amount_minor} ${price.currency} minor units, expires ${String(quote.expires_at)}`);

  console.log("4. User approves the exact commitment hash (simulated PA surface)");
  const approval = signDoc(
    {
      protocol_version: "0.1",
      approval_id: randomUUID(),
      quote_id: quote.quote_id,
      capability_id: capability.capability_id,
      business: quote.business,
      commitment_hash: quote.commitment_hash,
      approver: { type: "user", pseudonymous_id: pseudonymousId, platform: "reference-agent" },
      approved_at: new Date().toISOString(),
      expires_at: quote.expires_at,
      single_use: true,
      nonce: `nonce-${randomUUID()}`,
      scope: { max_amount: cap, data_fields_consented: ["user.pseudonymous_id"], purpose: "Reserve appointment" },
      approval_method: "explicit_confirmation",
      payment_authorization: {
        authorization_id: `auth_${randomUUID()}`,
        quote_id: quote.quote_id,
        business: quote.business,
        payer: { pseudonymous_id: pseudonymousId, platform: "reference-agent" },
        purpose: paymentPurpose,
        valid_until: quote.expires_at,
        method: "card_wallet",
        provider: "reference-test-wallet",
        token_reference: "tok_test_reference_only",
        amount_cap: cap,
        commitment_hash: quote.commitment_hash,
        status: "authorized",
      },
      extensions: {
        "io.github.jingyao1991.merchant-agent-protocol.reference": { agent_signing_key: signingKey(agentKey) },
      },
    },
    agentKey,
  );
  const recorded = await call("POST", `${actionsPath}/approve`, approval);
  assert(
    recorded.approval_id === approval.approval_id && verifyDoc(recorded, signingKey(agentKey)),
    `approval recorded, bound to commitment hash (${String(recorded.approval_id)})`,
  );

  console.log("5. Execute (idempotent); payment authorization rides inside the approval");
  const executeBody = {
    quote_id: quote.quote_id,
    approval_id: approval.approval_id,
    idempotency_key: `exec_${randomUUID()}`,
  };
  const receipt = await call("POST", `${actionsPath}/execute`, executeBody);
  const details = ((receipt.outcome as Record<string, unknown>)?.details ?? {}) as Record<string, unknown>;
  assert(verifyDoc(receipt, signingKeys, { archival: true }), `signed receipt issued: booking ${String(details.booking_reference)}`);
  const replay = await call("POST", `${actionsPath}/execute`, executeBody);
  assert(replay.receipt_id === receipt.receipt_id, "idempotent replay returns the same receipt, no double booking");

  console.log("6. Fetch receipt + status (follow-up references the receipt)");
  const fetched = await call("GET", `${actionsPath}/receipts/${String(receipt.receipt_id)}`);
  assert(verifyDoc(fetched, signingKeys, { archival: true }), "fetched receipt signature verifies");
  const status = await call("GET", `${actionsPath}/status/${String(receipt.receipt_id)}`);
  const events = (status.lifecycle_events ?? []) as Array<Record<string, unknown>>;
  console.log(`  status: ${String(status.status)}, ${events.length} lifecycle events (${events.map((e) => e.event_type).join(" -> ")})`);
  console.log("\nEnd-to-end lifecycle complete: discover -> quote -> approve -> execute -> receipt ✓");
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
