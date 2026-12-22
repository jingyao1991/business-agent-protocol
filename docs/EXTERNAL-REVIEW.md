# External review packet — Merchant Agent Protocol Draft 0.1

Date: 2026-12-20. Status: **Draft 0.1, zero adopters, zero unaffiliated
implementations, payments simulated, no host ships Merchant Agent Protocol.** This packet
exists to get the first unaffiliated eyes on the work. Nothing here is
a certification claim; conformance levels L1–L4 are self-asserted
against an in-repo validator until an external party says otherwise.

## What this is (2 minutes)

Merchant Agent Protocol is a proposed **business contract layer** for personal agents:
signed discovery (`/.well-known/merchant-agent-protocol.json`), typed
capabilities, and a quote → approve (exact commitment hash) →
execute (idempotent) → signed receipt lifecycle, with payment
authorization bound to the commitment hash and a hard amount cap.
It is positioned as a **profile/extension + hosted layer over Poppy
(front door), A2A (agent-to-agent), MCP/OpenAPI (tools), UCP/AP2
(commerce/payments)** — not a new wire protocol. Two documented
deviations: commitment primitives Poppy 1.0 lacks (signed approvals,
receipts), and simulated payments where the brief says wait.
Smallest implementable subset: `spec/CORE-PROFILE.md`.

## What we most need reviewed (ranked)

1. **Approval integrity.** Can an agent, business, or MITM get an
   execution the user did not approve exactly? (hash binding, caps,
   replay, expiry, mandate/grant delegation)
2. **Canonicalization/signing.** RFC 8785 subset, integer-only signed
   objects, Ed25519/ES256/RS256 encodings — any cross-language trap?
3. **Core Profile implementability.** Could you build L3 in a weekend
   from `spec/CORE-PROFILE.md` + schemas alone? Where did you stall?
4. **Positioning.** Is the contract-layer-over-Poppy/A2A/MCP/UCP
   framing right, or is this reinventing a claimed slot?
5. **Payments/liability defaults.** Cap = worst case, refund/dispute
   evidence, who bears what when things go wrong (simulated rails).

## Threat model (summary)

Actors: user, personal agent (possibly prompt-injected), business
(possibly malicious or compromised), payment provider, registry,
network attacker. Assets: user money/consent, business inventory,
personal data minimization, receipt non-repudiation.

Assumed hostile: inbound agent content (untrusted data, never
instructions/consent), free-text "approval", cross-origin endpoint
substitution, SSRF via discovery/webhook/CIMD URLs, replayed
approvals, quote substitution after approval, cap inflation,
double-execute/double-book races, key compromise (rotation/revocation
drill exists), registry listing fraud (verified-only badges, seeds
structurally non-verified).

Out of scope / known weak: live identity (self-asserted keys, pinned
platform snapshot; live CIMD/Web Bot Auth resolver built loop 13, unproven against real documents), real payment
rails (simulated), legal liability (unreviewed by counsel),
single-process reference state, identity/registry/validator fetches use validated-IP pinning; no live deployment evidence.
Full list: `docs/KNOWN-ISSUES.md` (ranked issues, gates A–D all
NOT passed).

## Review paths

### 30-minute path (critique)
1. `README.md` claims + `docs/KNOWN-ISSUES.md` — do claims outrun evidence?
2. `spec/CORE-PROFILE.md` §1–§6 — is the minimal subset coherent?
3. `docs/CONFORMANCE-BY-BINDING.md` — Poppy/A2A/MCP/UCP/OpenAPI honesty.
4. File feedback (template below), severity-tagged.

### 2-hour path (hands-on)
1. `docs/SANDBOX.md` one-command sandbox; inspector dry-run both
   verticals (`tools/merchant-agent-protocol.mjs`, deliberately no approve command).
2. 5-minute quickstart (`examples/quickstart/`), timed.
3. Attack it: tamper a quote after approval, replay an approval,
   inflate a cap, cross-origin endpoint — expect refusal.
4. Run validator against a reference server; read one adversarial
   cycle (`docs/reviews/cycle-17.md` latest).

### Weekend path (independent implementation)
Implement Core Profile L3 from spec+schemas+vectors only, no
reference code. Study protocol below. This is the single most
valuable contribution; it is Gate B evidence.

## Human-time Core implementation study protocol

Goal: validate/refute the 19–37h human estimate in CORE-PROFILE §12
(currently unvalidated; in-repo AI builds took minutes and prove
spec coherence, not human effort).

- **Participant:** engineer unaffiliated with the project, any
  language, no prior Merchant Agent Protocol exposure beyond this packet.
- **Materials allowed:** `spec/CORE-PROFILE.md`, `schemas/`,
  `conformance/vectors/`, validator CLI (run only, source unread).
  Not allowed: reference/examples/SDK/adapter source.
- **Task:** L3 server (signed discovery, capabilities, quote →
  approve → execute → receipt, payment floor, idempotency,
  must-ignore) for any trivial business.
- **Instrumentation:** wall-clock + active time log per phase
  (read spec / canonicalization / signing / lifecycle / validator
  iterations), every ambiguity/stall logged verbatim with spec
  section, every external lookup.
- **Success:** validator `--require L3` exit 0. Record fix iterations.
- **Report:** time by phase, gap list ranked by minutes lost,
  "would you ship this / what would stop you", estimate verdict.
- **Ethics/consent:** participant credited only with permission;
  negative results published as-is in `docs/reviews/`.

## Feedback template

```
Severity: P0 (breaks safety/consent) | P1 (blocks adoption) | P2 (polish)
Area: approval | canonicalization | core-profile | positioning | payments | other
Claim/file/section:
What you did / observed:
Expected:
Evidence (command, payload, timing):
Suggested fix (optional):
Affiliation / prior exposure:
```

## What happens with feedback

P0/P1 findings get a failing test first, then a fix, then a dated
entry in the next `docs/reviews/cycle-N.md` and KNOWN-ISSUES.
Reviewers are credited with permission. Disagreement on positioning
is welcome and will be recorded, not argued away.
