# Security Policy

BAP moves commitments and money-adjacent authorizations between personal
agents and businesses. Its security properties are part of the protocol, not
implementation details — so this document covers both the threat model the
design must withstand and how to report vulnerabilities.

> Status: Draft 0.1. The threat model below is a design target for review,
> not a claim that any implementation achieves it yet. Adversarial review is
> explicitly requested.

## Reporting a vulnerability

- **Do not open a public issue** for exploitable vulnerabilities in the
  spec, schemas, reference implementation, or conformance suite.
- Report privately to the repository maintainers (until a dedicated
  security address exists, use GitHub's private vulnerability reporting on
  this repository, or contact the repository owner through GitHub).
- Include: affected component/version, description, reproduction or proof of
  concept, and impact assessment.
- Expect an acknowledgement within 5 business days. We will coordinate a
  disclosure timeline with you, credit reporters who wish to be credited,
  and publish fixes with an advisory once downstream implementers have had
  a reasonable window to update. Good-faith research within this policy
  will not be met with legal threats.

Design-level concerns that are not directly exploitable (e.g. "this
liability default creates a bad incentive") are welcome as public issues —
that debate should happen in the open.

## Threat model summary

**Assets:** user consent and approval integrity; commitment terms (price,
cancellation, data released); payment authorization; receipt/dispute
evidence; user identity and personal data; business inventory/capacity;
reputation signals.

**Actors:** honest users/agents/businesses; malicious or compromised
agents; malicious businesses; impersonators of either side; network
attackers; abusive-but-authenticated participants (spam, inventory
hoarding, quote farming).

**Key threats and design responses:**

| Threat | Design response |
|--------|-----------------|
| **Business impersonation** — fake discovery doc harvesting approvals/payments | Discovery document signed; identity anchored in domain control + signing keys with rotation; optional registry attestation for legal identity/licensing; agents verify signatures before proposing |
| **Agent impersonation / stolen sessions** | Agent platform identity + per-user pseudonymous ID; mutual authentication; signed requests; replay protection (nonces/timestamps); scoped, expiring, revocable grants |
| **Approval reuse / bait-and-switch** — approval for deal A applied to deal B, or terms changed after approval | Approval is bound to the hash of the exact commitment; any term change = new quote = new approval; payment authorization bound to the same hash and amount cap |
| **Quote tampering / repudiation** — either side denies the agreed terms | Quotes and receipts are signed by the business; approvals signed by the agent side; dispute evidence bundle = discovery version + quote + approval + receipt, verifiable by third parties |
| **Double execution / retries** | Idempotency keys required on execute; duplicate submissions return the original receipt, not a second charge/booking |
| **Consent expansion via conversation** — business agent talks user/agent into more than approved | Conversation channel cannot expand consent; every commitment still goes through Quote → Approve → Execute; transcripts auditable |
| **Data over-collection** | Data minimization by construction: each capability declares required fields; agent releases only fields covered by grant + approval; businesses never receive raw user identity by default |
| **Inventory abuse** — agents hoarding holds/reservations, no-show farming | Rate limits, proof of user intent for scarce actions, deposits/holds, cancellation terms inside the signed commitment, reputation signals both directions |
| **Agent spam / DoS against businesses** | Declared rate limits and agent-conduct policies in discovery doc; violations auditable; businesses may require stronger proof-of-intent |
| **Unknown-outcome execution** — timeout where neither side knows if it executed | Idempotent execute + receipt status queries by idempotency key/receipt ID; "unknown" is a first-class state, never silently retried into a duplicate |
| **SSRF via callback URLs** — webhook/subscription endpoint pointing at metadata or intranet addresses, DNS rebinding, redirect hops | HTTPS-only public-address guard at registration and before every delivery, IP-pinned connection with hostname certificate verification, redirects never followed, per-endpoint rate limiting (EVENTS §4.1/§5) |
| **Key compromise** | Key rotation via well-known key set; short-lived session credentials; revocation propagates to sessions and webhooks |

**Out of scope / inherited:** payment-network fraud rules (chargebacks
reference receipts but are governed by the payment rail); endpoint security
of user devices; the honesty of a business's off-protocol behavior (BAP
makes commitments provable, it cannot make a kitchen cook well).

## Implementation requirements (normative intent)

Implementations claiming BAP conformance must, at minimum: verify discovery
and quote/receipt signatures; bind approvals to commitment hashes; enforce
idempotency on execute; scope and expire grants; honor revocation; release
only declared data fields; and pass the security cases in the conformance
suite for their claimed level (L1–L4). See [spec/CORE.md](spec/CORE.md)
§4–§5, §10–§11.
