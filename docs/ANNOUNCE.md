# Announcing the Merchant Agent Protocol (Draft 0.1)

*Draft launch post — not yet published. Honest-status version: this is a
design draft seeking design partners, not a launched standard.*

---

Personal agents are getting good at deciding what to do — book the table,
reschedule the appointment, order the part. They're still bad at *doing* it,
because the only doors into a business are bespoke connectors that don't
scale, or browser automation: an agent pretending to be a human clicking a
website, breaking every time the UI changes, with no shared consent model
and no verifiable record of what was agreed.

The existing protocol stack covers a lot of this. MCP gives agents tools.
The Personal Agent Protocol (PAP/Poppy) gives them discovery, sign-in, and
sessions that span web, APIs, and company-agent conversations. UCP/ACP
cover retail checkout. AP2 covers payment mandates.

What none of them cover is the **contract**: typed business capabilities
with commitment semantics. A binding quote. User approval bound to the exact
deal — this table, this price, this cancellation fee — not to a vague
intent. A signed receipt both sides can verify. Modify, cancel, refund, and
dispute as protocol operations instead of support tickets. Liability
defaults when something goes wrong. And conformance levels so "we support
it" is a test result, not a logo.

That's the layer the **Merchant Agent Protocol** is designed to be:
the general business contract layer designed to run *over* PAP sessions
(live guest surface implemented, 79/79 local checks; no HTTPS deployment, live validator, sign-in, or real PAP host yet), MCP, or
plain HTTPS, and to bind payment authorization to commitments instead
of replacing payment rails (payments simulated only today — no live
rails, no AP2 mandate alignment yet).

The whole lifecycle fits in one line:

```
Propose → Quote → Approve → Execute → Receipt → Follow-up
```

A business publishes a signed discovery document at
`/.well-known/merchant-agent-protocol.json` advertising typed capabilities
(reserve, order, cancel, support, …) with schemas, pricing, and policies.
Quotes are signed and binding until expiry. The user approves the hash of
the exact commitment on their agent's surface; that approval can't be
reused for a different deal. Execution is idempotent. The receipt is signed,
and follow-up operations reference it. Consent is scoped and revocable, data
release is minimized to what the approved action needs, and an optional
merchant-agent-protocol conversation channel can advise and negotiate — but can never
expand consent.

## Where we are, honestly

This is **Draft 0.1**, started this month. **There are no adopters yet.**
No business runs Merchant Agent Protocol in production and no agent platform has committed to
it. What exists: a core spec draft, positioning and market research, JSON
Schemas validated 22/22, a TypeScript reference implementation (business
server + agent client; `bash reference/typescript/demo.sh` on Node ≥ 22.6
runs the whole lifecycle plus validator in about a second), TypeScript
and Python SDKs (94/94 and 172/172 checks), a capability-manifest compiler
and hosted-gateway prototype so small businesses don't have to implement
the protocol themselves, and an in-repo conformance
validator (shares no code with the reference server; self-tested) passing 31/31 checks at L4 against the reference server — so "we support it" is already a
test result, not a logo, even at Draft 0.1. That is self-tested,
not certification: zero independent implementations exist yet.
Upstream evidence is narrow and dated — the Poppy live guest
surface passes 79/79 local checks and the Poppy kit validator passes
offline on its live-generated `poppy.json` (2026-12-20, 8/0/0/6; no
HTTPS deployment, live validator, sign-in, or real PAP host) and the
A2A adapter interoperates with
the official `@a2a-js/sdk` 1.3.0 client (2026-12-20, conformance
suite not run); see docs/CONFORMANCE-BY-BINDING.md for claim rules.
The spec *will* change — pre-1.0 minor versions may break, and we
say so wherever a version number appears.

We are deliberately not starting with retail checkout, where UCP/ACP already
compete. The wedge is **appointments and reservations** — restaurants,
clinics, salons, local services — where quote/hold/cancel/receipt pain is
acute, payments are simpler, and no protocol owns the contract layer yet.
Local-services marketplaces are next.

Governance matters as much as the wire format. Merchant Agent Protocol is Apache-2.0 (spec text
intended CC-BY), developed in public, interoperate-first with PAP/MCP/AP2/
UCP, and committed in writing to neutral-foundation governance if adoption
makes neutrality the bottleneck — the path MCP, A2A, and AP2 took. A
protocol owned by one platform is a product feature; we're trying to build
the other thing.

## Who we want to hear from

- **Appointment/reservation and local-services platforms** (vertical SaaS,
  SMB platforms, marketplaces): one integration should eventually light up
  thousands of businesses. Tell us where the lifecycle breaks against your
  reality — holds, deposits, no-shows, multi-party bookings.
- **Agent builders**: implement the client side against the draft and file
  every ambiguity you hit. Ambiguity reports from implementers are the most
  valuable contribution at this stage.
- **Adversarial reviewers**: the consent model, approval binding, dispute
  evidence, liability defaults, and threat model need people trying to
  break them before real money depends on them.

We're looking for 5–10 implementing design partners before any broader
push. If that's you, open an issue titled `Design partner: <your thing>` in
the repo, or just start implementing and tell us what hurt.

Repo: https://github.com/jingyao1991/merchant-agent-protocol

Browser automation got agents this far. Businesses deserve a first-party
door, users deserve approval that means something, and both sides deserve
receipts. Help us design it before someone ships a worse version as a
walled garden.
