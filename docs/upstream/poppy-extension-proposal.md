# Proposal (DRAFT — NOT SUBMITTED): Appointments & service-business extension for the Personal Agent Protocol (Poppy)

Status: local draft for maintainer review. Do not submit upstream
without explicit approval. Target: Poppy GitHub issues / extension
process (per fundamentals brief §6–7: feed extensions upstream so the
schemas can become the reference rather than a fork). Poppy 1.0 frozen
2026-11-14; this proposal asks for nothing in Poppy core.

## 1. Summary

Define a domain-namespaced Poppy extension,
`jingyao1991.github.io/merchant-agent-protocol/appointments` (name per Poppy's extension
rules: non-reserved names are prefixed by a domain the proposer
controls), carrying typed service-business semantics Poppy deliberately
leaves open: service catalog, availability, booking create/change/
cancel, quote request, and human handoff — with binding-quote,
hash-bound approval, and signed-receipt semantics for the committing
steps. A business implementing it remains a conforming Poppy 1.0
business; a Poppy agent that ignores the extension loses nothing it has
today (must-ignore).

## 2. Rationale

- Poppy is the consumer-to-company front door (discovery, session,
  OAuth sign-in, conversation, handoff), but its structured-action
  semantics are per-company: `apis[]` (OpenAPI/MCP) has no shared
  vocabulary for "book this slot at this exact price, cancellable until
  T, deposit D, no-show fee F."
- Commerce semantics are covered by UCP (shopping/food/lodging).
  Service businesses — salons, clinics, studios, repair, home services,
  consultations, classes — have no agreed schema in any current
  standard. This is the unclaimed ground, and it is mostly small
  businesses that will never design these schemas themselves.
- The Poppy roadmap already lists signed approvals/mandates and
  payments tied to approved terms. This extension is designed to
  *align* with those when they land (§6), and to be useful before them:
  the quote/approval/receipt objects are self-contained signed JSON.

## 3. What the extension defines

Advertised in `poppy.json` under `extensions`, alongside the existing
`jingyao1991.github.io/merchant-agent-protocol` cross-advertisement
(`adapters/pap/poppy.example.json` in this repo):

```json
"extensions": {
  "jingyao1991.github.io/merchant-agent-protocol/appointments": [{
    "version": "0.1",
    "profile": "appointments",
    "capabilities_url": "https://<domain>/.well-known/merchant-agent-protocol.json",
    "required": false
  }]
}
```

Eight capabilities (full definitions, typed input/output JSON Schemas,
and worked examples: `profiles/appointments/` in this repo):

| Capability | Semantics | Approval |
|---|---|---|
| `appointment.list_services` | Service catalog: ids, durations, indicative prices, intake fields, `bookable_online` | none, anonymous |
| `appointment.search_availability` | Indicative slots in a window; binds nothing | none, anonymous |
| `appointment.reserve` | Binding signed quote holding the slot → approve exact hash → execute → signed receipt | user approval |
| `appointment.reschedule` | Atomic swap via new quote cycle; original survives failure | user approval |
| `appointment.cancel` | Quote states exact refund/fee before approval; idempotent cancellation receipt | user approval |
| `appointment.status` | Authenticated read-only status + signed lifecycle events | none (authenticated) |
| `appointment.request_quote` | Custom/intake services: async binding quote or refusal with alternatives | user approval on issued quote |
| `appointment.request_handoff` | Disclosed AI/human state, ticket, callback window | none (authenticated) |

Normative rules carried by the extension (profile README §2–7):

- Only a signed quote binds price/terms; catalog/search prices are
  indicative and MUST NOT be presented as final.
- Quote states total price, deposit, free-cancel deadline, exact
  late-cancel and no-show fees, and a worst-case `amount_cap`; nothing
  above the cap, no undeclared fee, may ever be captured.
- Approval is single-use and bound to the quote's `commitment_hash`
  (SHA-256 over canonical JSON, `spec/CANONICALIZATION.md`); approval
  rendering shows exact terms; summary/quote conflict blocks approval.
- Execute is idempotent; receipts are signed and stable across
  reschedules (`booking_reference` human handle, receipt id protocol
  handle); cancellation of a cancelled booking returns the original
  cancellation receipt.
- Data minimization: catalog/availability require no user data;
  booking requires only a pairwise pseudonymous id (Poppy `sub`);
  contact/intake fields are declared per-field with purpose/retention.
- Business-initiated changes are proposals requiring user-approved
  reschedule, never fait accompli; lifecycle events are signed,
  sequenced, replayable, with status polling as reliability floor.
- Handoff and AI-vs-human disclosure follow Poppy conversation rules;
  conversation/handoff never expands consent.

## 4. Schema references

All schemas are JSON Schema draft 2020-12, closed objects with
namespaced `extensions`, must-ignore for unknown fields except
price/consent/safety-bearing ones (`spec/MUST-IGNORE-AND-VERSIONING.md`):

- Capability / quote / approval / receipt / lifecycle-event / error /
  dispute-evidence: `schemas/*.schema.json`
  (`$id` under `https://jingyao1991.github.io/merchant-agent-protocol/schemas/0.1/`)
- Appointments profile + worked examples (8 capabilities, binding
  reserve quote with deposit/late-cancel/no-show, recomputable
  commitment hash): `profiles/appointments/README.md`,
  `capabilities.example.json`, `quote.example.json`
- Default scope vocabulary with change/reversibility/personal-data
  hints (bookings/orders/account/messages): `spec/SCOPES.md`
- Conformance: L1–L4 + appointments additions, behavioural validator
  and adversarial/fault harnesses: `conformance/`

## 5. Compatibility

- **No Poppy core change.** Discovery, sessions, OAuth/PKCE, DPoP,
  pairwise ids, conversation, and handoff are reused as specified in
  Poppy 1.0. Signed-out catalog/availability work with `auth.disabled`
  businesses and zero OAuth setup.
- **Must-ignore:** agents not implementing the extension skip it;
  businesses MUST NOT require it for Poppy-conforming access
  (`extension_required` only for the extension's own endpoints).
- **Versioning:** extension versioned independently (semver; same major
  = compatible, mirroring Poppy/MCP lifecycle: draft → RC → stable →
  deprecated ≥12-month sunset → removed, archival receipt verification
  indefinite).
- **Transport:** capabilities ride Poppy's `apis[]` channel (HTTPS JSON;
  MCP/OpenAPI bindings generated from one capability manifest,
  `docs/MANIFEST.md`). Every write is idempotent by request/idempotency
  key; inbound content is data, never instructions; tokens/keys stay
  out of model context — Poppy's security rules adopted normatively.
- **Payments:** authorization bound to commitment hash + amount cap,
  reusing AP2 mandates where applicable; retail checkout remains
  UCP/ACP system of record — one system of record per transaction.

## 6. Alignment asks / open questions for Poppy maintainers

1. When signed approvals/mandates land (roadmap #1), we will align the
   approval object format rather than defend a duplicate — is there a
   draft shape to align to early?
2. Same for payments tied to approved terms (roadmap #2) and push
   notifications (#3): our lifecycle-event webhook (signed, sequenced,
   retry/dead-letter/replay) is offered as implementation evidence.
3. Is a vertical-profile registry (appointments first) in scope for the
   Poppy extension process, or should profiles live with proposers and
   only be cross-advertised?
4. Naming: `jingyao1991.github.io/merchant-agent-protocol/appointments` vs a shorter
   registered name if the process prefers.

## 7. Evidence offered

Working reference implementation (appointments business), independent-
seller example, hosted-gateway prototype for small businesses,
conformance validator (30/30 L4), adversarial (265/265), fault-
injection (81/81), persistence/key-lifecycle drills — all in this repo,
Apache-2.0, Draft 0.1, zero adopters claimed. Honest limits: payments
simulated, no independent implementations yet, legal review pending
before 1.0.
