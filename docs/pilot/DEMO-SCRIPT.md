# 10-minute pilot demo script — sandbox, honest limits spoken

Audience: a prospective design partner who has agreed to a sandbox
conversation under [RUNBOOK.md](RUNBOOK.md) Phase 1/2, or an internal
rehearsal. This script authorizes no outreach by itself. Draft 0.1,
zero adopters, simulated payments, Gates A/B not passed — those
sentences are **spoken in the demo** (§0 and §5), not left in a
footnote. If you are not willing to say them out loud, do not run
the demo.

Prereqs: Node ≥ 22.6, repo cloned, two terminals, ports 8787/8791/
8793 free (or use `--ephemeral` / `--port-base` and adjust URLs).
Rehearse once: `node tools/sandbox.test.mjs` should be green on
the head you are demoing. No `npm install`; SDKs are unpublished.

## Timed script

### 0:00–1:00 — Frame, with limits first

Say, verbatim in substance:

> "This is Draft 0.1 of a business contract layer for personal
> agents — binding quote, approval bound to the exact deal, signed
> receipt. Honest limits up front: **zero adopters, no agent
> platform speaks this yet, payments are simulated, and our
> hardening Gates A and B are not passed.** What I can show you is
> the contract working end to end on this machine, and where it
> would break against your vertical. That breakage is the feedback
> we want."

### 1:00–2:30 — Start the sandbox (terminal 1)

```bash
cd merchant-agent-protocol
node tools/sandbox.mjs        # Ctrl-C stops everything
```

Point at the banner: three fictional businesses — reference
`http://127.0.0.1:8787`, seller (Maren & Oak) `http://127.0.0.1:8791`,
appointments `http://127.0.0.1:8793`. Say: ephemeral keys,
`*.example.com` domains, in-memory state, loopback HTTP; restart
and it is all gone; the launcher scrubs state/key env vars so a
real key cannot leak into a throwaway business.

### 2:30–5:00 — Inspect; never approve (terminal 2)

```bash
node tools/merchant-agent-protocol.mjs discover     http://127.0.0.1:8791
node tools/merchant-agent-protocol.mjs capabilities http://127.0.0.1:8793
node tools/merchant-agent-protocol.mjs dry-run      http://127.0.0.1:8791
node tools/merchant-agent-protocol.mjs dry-run      http://127.0.0.1:8793
```

Narrate: discovery is signed, anchored in domain + key, verified
locally. The dry-run is the **exact approval preview** — line
items, exact total, worst case, terms, expiry, `commitment_hash`.
The inspector deliberately has **no approve command**: consent
belongs on the personal agent's approval surface, not in a CLI.
Ask the partner: "Read that preview as your customer. What would
you miss?" Write down the answer verbatim.

### 5:00–7:30 — Transact as a personal agent

```bash
node examples/quickstart/agent.mjs http://127.0.0.1:8787
```

Narrate the ~40-line agent: discover → quote → approve the exact
hash → execute idempotently → signed receipt, every signature
verified locally. Say explicitly: approval is single-use and
hash-bound — a different total, even by a cent, is rejected; a
fresh idempotency key after execution is correctly
`409 approval_already_used`. Payment authorization is a simulated
token reference checked for shape/cap/purpose. **Nothing was
charged; there is no rail, wallet, or settlement.**

### 7:30–9:00 — Prove it like a skeptic

```bash
node conformance/validate.mjs http://127.0.0.1:8791 --require L4
node conformance/validate.mjs http://127.0.0.1:8793 --require L4
```

Narrate: in-repo validator, shares no code with the reference
server, self-tested — **not third-party certification, never say
"certified."** L1 discoverable → L2 quotable → L3 transactable →
L4 full lifecycle. The pilot milestone for a partner endpoint is
L3 ([ONBOARDING-CHECKLIST.md](ONBOARDING-CHECKLIST.md) A4).

### 9:00–10:00 — Close on fit, not on sale

Say, verbatim in substance:

> "Every business you just saw was written by the protocol's author
> and self-validated — same-author proof. The test that matters is
> your vertical against this lifecycle, in a sandbox, with test
> data. Small businesses should not implement this themselves:
> manifest once, compile the bindings, gateway-hosted path first.
> Where the lifecycle doesn't fit your domain is the most valuable
> thing you can tell us, and spec ambiguities are spec bugs we fix
> in the spec. There is no production commitment, no payment rail,
> and no date I can honestly give you for either."

Then stop the sandbox (Ctrl-C in terminal 1) and show the ports
refusing connections if asked. Offer the next step only as
RUNBOOK Phase 2 onboarding under
[RISK-AND-CONSENT.md](RISK-AND-CONSENT.md) — or no next step.
Both are acceptable outcomes; record which.

## If it fails live (fallback, in order)

1. **Port taken:** sandbox fails fast and names the flag. Re-run
   `node tools/sandbox.mjs --ephemeral` (or `--port-base 9000` →
   9000/9004/9006) and use the banner URLs. Say what happened;
   do not silently switch machines.
2. **A business dies mid-demo:** sandbox stops the rest and exits
   nonzero rather than leaving a half-dead set. Show that, restart
   once. Second failure: stop restarting.
3. **Command output contradicts the script:** believe the output.
   Read the error aloud, file it as an issue after the session,
   and mark the claim in this script for correction. Never narrate
   the expected output over the actual output.
4. **Total failure / no Node ≥ 22.6:** fall back to the recorded
   evidence only — `node tools/sandbox.test.mjs` result from
   rehearsal, [SANDBOX.md](../SANDBOX.md), validator levels in
   [conformance/README.md](../../conformance/README.md) — labelled
   as "not run live today," and reschedule the live half. Do not
   substitute slides claiming a run that did not happen.
5. **Partner asks to try real data / real money / production:**
   decline in the room, cite Gate C
   ([spec/ROBUSTNESS.md](../../spec/ROBUSTNESS.md) §4) and
   [RISK-AND-CONSENT.md](RISK-AND-CONSENT.md); offer test-data
   sandbox instead. This is a stop condition, not a negotiation.

## After the demo

Log date, audience (role, not private detail), commands actually
run, failures, verbatim approval-preview feedback, and next step
agreed or declined — per [METRICS-AND-FEEDBACK.md](METRICS-AND-FEEDBACK.md).
No partner name/quote used publicly without written consent.
