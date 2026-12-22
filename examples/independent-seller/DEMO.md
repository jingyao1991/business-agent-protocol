# Demo: an independent seller, discovered and bought from via Muse + Merchant Agent Protocol

**The story.** You sell your own goods and don't want a marketplace taking a
cut or owning your customer relationship. You run your own website. Behind it
sits *your* agent, speaking the Merchant Agent Protocol. A customer asks their
personal agent (Muse): *"Find me a gift for someone who loves tea, under
$75 — I'd rather buy from an independent seller."* Muse discovers your shop,
searches your catalog, gets a **signed, binding quote**, shows the customer the
exact terms, and only after the customer approves that exact deal does it
execute — returning a **signed receipt**. No scraping, no browser automation,
no marketplace.

This directory demonstrates that flow end-to-end:

- `server.mjs` — Maren & Oak, a fictional ceramics studio: human storefront at `/` plus Merchant Agent Protocol endpoints, same catalog/inventory for both (port 8791).
- `demo.mjs` — Muse's side: discovery, search, quote, approval, execute,
  receipt verification, narrated for demonstration.

> **Honest status:** Merchant Agent Protocol is Draft 0.1 with no adopters yet. This demo runs
> locally; payments are simulated (test token, no real charge); there is no
> live Muse integration yet — `demo.mjs` *plays the role* Muse would play,
> using the same protocol, schemas, and verification rules. What is real:
> signed discovery/quotes/receipts, commitment-hash-bound approval,
> idempotent execution, and the conformance/registry machinery referenced
> below.

## Run it

```bash
cd examples/independent-seller

# Terminal 1 — the seller site/agent (Maren & Oak, port 8791)
node server.mjs

# Terminal 2 — Muse, buying a gift under $75
node demo.mjs http://127.0.0.1:8791
# …or non-interactively, and with your own ask:
node demo.mjs http://127.0.0.1:8791 --yes --query "a gift for a coffee lover" --budget 60
```

Without `--yes`, the demo stops at the approval step and waits for you to
type `APPROVE` — that pause *is* the product: nothing executes on a
headline, a search result, or an agent's say-so. Only on the user's approval
of the exact commitment hash.

## Narration (what to say while it runs)

1. **User asks Muse** for a gift under a budget, preferring an independent
   seller. Muse needs sellers it can *transact* with, not pages to scrape.
2. **Discovery.** Muse fetches `/.well-known/merchant-agent-protocol.json` from the
   seller's domain and **verifies the signature** against the published
   signing key. This is the seller's identity anchor: domain + key, not a
   marketplace account. *(Screenshot: the `[MUSE] … discovery signature
   verifies` lines.)*
3. **Capabilities.** The seller agent advertises typed actions (search,
   order) with input/output schemas, approval requirements, and data
   requirements — a contract, not a web form.
4. **Search.** Muse searches the catalog for the gift within budget. The
   seller's agent answers from its own inventory; prices here are
   *indicative* until quoted.
5. **Binding quote.** Muse requests a quote for the chosen product. The
   seller returns a **signed quote**: line items, total, payment cap, terms
   (shipping/returns/cancellation), expiry, and a `commitment_hash` —
   SHA-256 of the canonical quote. The seller is bound by these terms.
   *(Screenshot: quote total, terms, commitment hash.)*
6. **User approval.** Muse presents the exact deal. The user's approval is
   a signed, single-use object bound to that commitment hash, with a
   pseudonymous user ID — the seller never receives raw identity, and the
   approval cannot be replayed or reused for a different deal.
7. **Execute.** Muse executes with an idempotency key; a retry returns the
   same receipt instead of double-ordering. Payment authorization rides
   inside the approval, capped at the quoted amount, token reference only —
   no card numbers ever touch the protocol.
8. **Signed receipt.** The seller issues a signed receipt matching the
   approved hash, with order reference and dispute window. Follow-up
   (status, shipping events, cancellation, dispute) references the receipt.
   *(Screenshot: receipt + order reference + lifecycle events.)*

The transcript labels each line `[USER → MUSE]`, `[MUSE → SELLER AGENT]`,
`[SELLER AGENT → MUSE]`, `[MUSE → USER]` so an audience can follow who sees
what: Muse sees typed capabilities and signed terms; the user sees the exact
deal and approves it; the seller sees a pseudonymous, hash-bound approval and
a capped payment authorization.

## How a real seller deploys this

1. **Domain + HTTPS.** Your shop lives on your domain — that's your identity
   anchor and your customer relationship, not a marketplace's.
2. **Keys.** Generate an Ed25519 signing keypair; publish the public key in
   your signed discovery document; keep the private key in your server/KMS.
   Rotation/revocation rules: `spec/TRUST-AND-IDENTITY.md`.
3. **Implement Merchant Agent Protocol** behind your site: discovery document, capabilities,
   quote/approve/execute/receipt endpoints. Fastest path: hand
   `kit/SKILL.md` to a coding agent in your codebase, or start from
   `reference/typescript/` and the SDKs in `sdk/`. Catalog/pricing truth
   stays in your existing system; Merchant Agent Protocol is the contract layer in front of it.
4. **Verify yourself** with the public conformance validator —
   `node conformance/validate.mjs https://your-shop.example --require L3`
   (L4 for full lifecycle). Claims are checked, not declared.
5. **Get listed in the verified registry** (`registry/`): submit your
   domain; the registry fetches your discovery doc, verifies the signature,
   runs the validator against your live endpoints, and issues a signed,
   expiring badge at the level you actually achieved. Re-verification keeps
   it honest; failure suspends the listing. No pay-to-rank.
6. **Operate:** honor signed quotes, issue signed receipts, emit lifecycle
   events (shipped, delivered, refunded), handle disputes from the evidence
   bundle (discovery version + quote + approval + receipt).

## How Muse finds you

- **Registry search:** Muse queries the verified registry by capability /
  action type / conformance level (e.g. product search + order, L3+) and
  gets sellers whose claims were machine-verified — this is the
  anti-spam answer to open registries.
- **Direct domain:** the user names your shop, or Muse already knows it;
  Muse fetches `/.well-known/merchant-agent-protocol.json` and verifies it directly.
  The registry is a discovery aid, never a gatekeeper: direct discovery
  always works.
- **Adapters:** if you already run PAP (Poppy) sessions or expose MCP tools,
  Merchant Agent Protocol composes with them (`adapters/pap/`, `adapters/mcp/`) — Merchant Agent Protocol adds the
  business contract (binding quote, hash-bound approval, signed receipt,
  disputes) those layers don't define.

Either way, before transacting Muse re-verifies your discovery signature,
quote signature, and commitment hash itself. Trust is cryptographic and
re-checked per transaction, not a badge taken on faith.

## Honest limits of this demo

- **Payments simulated.** The demo uses a test token reference; no money
  moves. Real deployment binds a wallet/AP2-style mandate to the same
  commitment hash and amount cap (`spec/PAYMENTS-AND-LIABILITY.md`).
- **No live Muse integration yet.** `demo.mjs` is a stand-in personal
  agent implementing the client side faithfully (same canonicalization,
  verification, and approval rules as `sdk/typescript/`). Wiring Merchant Agent Protocol
  discovery into Muse itself is the adoption step this protocol is
  designed to enable.
- **Local, single seller, in-memory.** No shipping carriers, tax engine,
  inventory contention, or multi-party orders — the spec covers these
  (`spec/MULTIPARTY-AND-FAILURE.md`, `spec/EVENTS-AND-LIFECYCLE.md`); the
  demo keeps the happy path legible.
- **Draft 0.1.** Schemas and semantics will change with design partners;
  liability defaults need legal review before 1.0. Pin versions, run
  behind a flag.
