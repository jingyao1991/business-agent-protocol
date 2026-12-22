# Design-partner sandbox

One command starts every runnable Merchant Agent Protocol example business on your
machine, so a prospective design partner — a vertical-SaaS team, a
personal-agent developer, a skeptic — can go from clone to a verified
quote → approve → execute → receipt lifecycle in minutes, without
starting three servers by hand or guessing ports.

```bash
git clone https://github.com/jingyao1991/merchant-agent-protocol
cd merchant-agent-protocol
node tools/sandbox.mjs        # Ctrl-C stops everything
```

Requires Node ≥ 22.6 (the reference business and SDK run as
TypeScript source; the seller and appointments examples alone run on
Node ≥ 18). No `npm install`: the SDKs are not published to npm/PyPI
yet — that is still the top adoption blocker, tracked in
[reviews/cycle-6.md](reviews/cycle-6.md) and
[PUBLISHING.md](PUBLISHING.md).

## What you get

| Business | Default URL | What it demonstrates |
|---|---|---|
| `reference` — Northwind Studio (reference implementation) | `http://127.0.0.1:8787` | The minimal core surface; the [quickstart agent](../examples/quickstart/README.md)'s target, and the smallest codebase to read |
| `seller` — Maren & Oak (independent seller) | `http://127.0.0.1:8791` | Retail: catalog search, binding quote with inventory hold, order/cancel/support, grants, event subscriptions. Human storefront at `/`, same inventory as agents see |
| `appointments` — Northwind Studio (appointments profile) | `http://127.0.0.1:8793` | Services: all 8 profile capabilities, slot holds with no double-booking, deposit + late-cancel/no-show terms under one `amount_cap` worst case |

Default ports are each example's own documented default, so commands
from their READMEs work verbatim. Options:

```bash
node tools/sandbox.mjs --ephemeral                 # OS-assigned ports (CI, parallel runs)
node tools/sandbox.mjs --port-base 9000            # 9000 / 9004 / 9006
node tools/sandbox.mjs --only seller,appointments  # subset
node tools/sandbox.mjs --json                      # one JSON ready-line for scripts
```

The banner prints each business's URL, discovery document, human
page, and copy-paste commands. Child logs go to stderr, prefixed by
business; stdout stays clean. If a port is taken, the sandbox fails
fast and tells you which flag fixes it. If any business dies
mid-session, the sandbox stops the rest and exits nonzero rather
than leaving you poking at a half-dead set. Ctrl-C (SIGINT/SIGTERM)
stops every child and exits 0.

## The first session (what a partner actually does)

With the sandbox running, in another terminal:

```bash
# 1. Inspect — every signature verified locally, nothing approved.
#    The inspector deliberately has no approve command: consent
#    belongs on the personal agent's approval surface.
node tools/merchant-agent-protocol.mjs discover     http://127.0.0.1:8791
node tools/merchant-agent-protocol.mjs capabilities http://127.0.0.1:8793
node tools/merchant-agent-protocol.mjs dry-run      http://127.0.0.1:8791   # exact approval preview
node tools/merchant-agent-protocol.mjs dry-run      http://127.0.0.1:8793

# 2. Transact as a personal agent (~40 lines, simulated approval).
node examples/quickstart/agent.mjs http://127.0.0.1:8787

# 3. Prove conformance like a skeptic (independent validator).
node conformance/validate.mjs http://127.0.0.1:8791 --require L4
node conformance/validate.mjs http://127.0.0.1:8793 --require L4
```

What to look at while you do it:

- **Discovery is signed**, anchored in the business's domain + key —
  not a marketplace listing. In the sandbox the keys are ephemeral
  and the domains are `*.example.com`; the verification math is the
  same as production.
- **The quote is the contract.** Line items, exact total, terms,
  expiry, and a `commitment_hash`. The approval preview the
  inspector renders is exactly what a user would be asked to
  approve, and approval binds to that hash — a different total, even
  by a cent, is rejected.
- **Execute is idempotent** when you retry with the same
  idempotency key (the SDK generates a fresh key per call unless you
  pass `idempotencyKey`; a fresh key after execution is correctly a
  `409 approval_already_used`, because approvals are single-use).
- **The receipt is signed** and follow-up (status, cancel, dispute
  evidence, event replay) references it.

## Honest limits

- **Draft 0.1, zero adopters.** No personal-agent platform speaks
  Merchant Agent Protocol yet, including the one this project is developed with. The
  sandbox proves the contract layer works end to end on your
  machine; it does not prove anyone will show up to use it. That is
  the distribution problem, and it is not solved.
- **Simulated payments, no real money.** Payment authorizations are
  token references checked for shape, cap, and purpose. There is no
  payment rail, no wallet, no settlement. Nothing you do in the
  sandbox charges anyone.
- **Fictional businesses, in-memory state, ephemeral keys.** Restart
  the sandbox and quotes, bookings, orders, and receipts are gone.
  The launcher also scrubs `MERCHANT_AGENT_PROTOCOL_STATE_FILE` / `MERCHANT_AGENT_PROTOCOL_KEY_FILE` /
  `MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM` / `MERCHANT_AGENT_PROTOCOL_EVENTS_TOKEN` from the child
  environment, so a shell that exports them cannot silently persist
  sandbox state or load a real key into a throwaway business.
- **Loopback HTTP only.** Real deployments serve HTTPS on the
  business's own domain with persistent keys
  ([KEY-CUSTODY.md](KEY-CUSTODY.md)) and durable state; the seller
  example shows a JSONL persistence pattern, the appointments
  example is deliberately in-memory.
- **Same-author proof.** Every business here was written by the
  protocol's author and self-validated. An independent
  implementation timing itself against the
  [Core Profile](../spec/CORE-PROFILE.md) is the test that matters,
  and it has not happened yet.

## Verify the sandbox itself

```bash
node tools/sandbox.test.mjs
```

Boots the sandbox on ephemeral ports, runs inspector dry-runs
against seller + appointments, the quickstart agent against
reference, and a full SDK lifecycle (including idempotent
re-execute) against both partner verticals; then SIGINTs it and
asserts every port refuses connections afterwards. 35 checks,
~2–3 seconds locally. If the one-command path rots, this fails.

## Pilot readiness (no pilot has run)

[pilot/](pilot/RUNBOOK.md) holds the Loop 14 design-partner pilot
pack — [runbook](pilot/RUNBOOK.md) (phases gated on explicit
approval; Gates A/B not passed),
[onboarding checklist](pilot/ONBOARDING-CHECKLIST.md) (manifest → L3),
[10-minute demo script](pilot/DEMO-SCRIPT.md),
[metrics & feedback](pilot/METRICS-AND-FEEDBACK.md), and
[risk & consent](pilot/RISK-AND-CONSENT.md). Readiness only: zero
adopters, simulated payments, nobody contacted, and nothing in that
pack authorizes outreach or a production pilot.

## Next steps, by role

- **Vertical SaaS / business platform**: you are the design partner
  this exists for. Read the [Core Profile](../spec/CORE-PROFILE.md)
  (the smallest implementable subset, with everything else named as
  extension-tier), or describe your business once as a
  [capability manifest](MANIFEST.md) and compile the bindings. The
  [kit](../kit/SKILL.md) is written to hand to a coding agent.
  Where the lifecycle doesn't fit your domain is the most valuable
  feedback there is — see "Become a design partner" in
  [CONTRIBUTING.md](../CONTRIBUTING.md).
- **Personal-agent developer**: SDKs in
  [sdk/typescript](../sdk/typescript/) and
  [sdk/python](../sdk/python/) (`approvalPreview`, `formatMoney`,
  `simulatedPaymentAuthorization` included). Point `MerchantAgentProtocolClient` at a
  sandbox URL and you are integrating against the real wire format.
- **Small business**: you should never implement a protocol. The
  hosted [gateway](../gateway/) prototype is the intended path —
  onboard once, keep your domain, pricing, and terms.
- **Skeptic**: run the conformance validator and the adversarial
  suites in [conformance/](../conformance/) against the sandbox
  businesses, and file what breaks. Spec ambiguities are spec bugs.
