#!/usr/bin/env node
// Merchant Agent Protocol 5-minute quickstart: a personal agent transacts with a business.
// In a published world the import is "@merchant-agent-protocol/sdk";
// in this repo it is the relative path (SDKs are not on npm/PyPI yet).
import { MerchantAgentProtocolClient, approvalPreview, simulatedPaymentAuthorization }
  from "../../sdk/typescript/src/index.ts";

const baseUrl = process.argv[2] ?? "http://127.0.0.1:8787";
const client = new MerchantAgentProtocolClient({ baseUrl });

// 1. Discover + capabilities (signatures verified locally).
const discovery = await client.discover();
const [capability] = await client.capabilities();
console.log(`Business: ${discovery.business.legal_name} (${discovery.conformance_level})`);
console.log(`Capability: ${capability.capability_id}`);

// 2. Binding quote.
const quote = await client.quote(capability.capability_id, {
  service_id: "haircut",
  starts_at: new Date(Date.now() + (7 + Math.random() * 30) * 86400_000).toISOString(),
  party_size: 1,
});

// 3. Show the user EXACTLY this, get explicit confirmation, then
//    approve the hash that was shown. (Simulated confirmation here;
//    a real agent renders approvalPreview on its approval surface and
//    never auto-approves.)
const preview = approvalPreview(quote);
console.log("\n" + preview.text);
const approval = await client.approve({
  quote,
  commitmentHash: preview.commitmentHash,
  approver: { type: "user", pseudonymous_id: "user_quickstart", platform: "quickstart-agent" },
  purpose: "Reserve appointment",
  paymentAuthorization: simulatedPaymentAuthorization(), // demo only, no live rails
});

// 4. Execute idempotently; verify the signed receipt.
const receipt = await client.execute({
  quoteId: quote.quote_id,
  approvalId: approval.approval_id,
  expectedCommitmentHash: quote.commitment_hash,
});
console.log(`\nReceipt ${receipt.receipt_id}: ${receipt.status}, charged ` +
  `${receipt.amount_charged.amount_minor} ${receipt.amount_charged.currency} minor units`);
console.log("Quickstart complete: discover -> quote -> approve -> execute -> receipt ✓");
