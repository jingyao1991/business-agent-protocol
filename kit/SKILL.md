---
name: implement-merchant-agent-protocol
description: Implement the Merchant Agent Protocol Draft 0.1 in a business codebase — survey the business, choose a conformance level and vertical profile, generate the signed discovery document and keys, implement typed capabilities with quote/approve/execute/receipt, apply canonicalization and signing rules, run the conformance validator, fix failures, and report. Use when a business or vertical-SaaS platform wants personal agents to transact with it first-party instead of via connectors or browser automation.
---

# Implement the Merchant Agent Protocol (Draft 0.1)

You are a coding agent working **inside a business's codebase**. Your job:
make that business transactable by personal agents over Merchant Agent Protocol — signed
discovery, typed capabilities, binding quotes, approval bound to the exact
deal, idempotent execution, signed receipts — and prove it with the
conformance validator, not with assertions.

> **Honest status.** Merchant Agent Protocol is Draft 0.1 (started 2026-12-19). There are no
> adopters yet, the spec will change, and breaking changes are expected
> before 1.0. Implement behind a feature flag / separate routes, pin the
> version you implemented (`0.1`), and tell the business owner all of this
> up front. What is solid today: normative JSON Schemas, a reference
> implementation, and an in-repo validator (shares no code with the
> reference server; self-tested, not certification) that passes
> 31/31 checks at L4 against it. Zero independent implementations;
> payments in the examples are simulated only (no live rails). The reference demo and validator need Node ≥ 22.6
> (native TypeScript type stripping); no `npm install` anywhere. Legal review of the liability defaults is still open
> (`spec/PAYMENTS-AND-LIABILITY.md` §10) — do not present the defaults as
> legal advice.

## Sources of truth (read before writing code)

Paths are relative to the Merchant Agent Protocol repository root. If you only have this kit,
fetch the repo: <https://github.com/jingyao1991/merchant-agent-protocol>

| Question | Read |
|---|---|
| Lifecycle, actors, conformance levels | `spec/CORE.md` |
| Exact wire shapes (normative) | `schemas/*.schema.json`, index in `schemas/README.md` |
| Exact bytes hashed/signed | `spec/CANONICALIZATION.md` (single definition) |
| Identity, keys, attestation tiers T0–T4, abuse | `spec/TRUST-AND-IDENTITY.md` |
| Payments, refunds, liability defaults | `spec/PAYMENTS-AND-LIABILITY.md` |
| What the user sees/approves | `spec/APPROVAL-UX.md` |
| Events, webhooks, status polling | `spec/EVENTS-AND-LIFECYCLE.md` |
| Multi-party, idempotency, failure semantics | `spec/MULTIPARTY-AND-FAILURE.md` |
| Discovery, validator, badges | `spec/DISCOVERY-AND-VERIFICATION.md` |
| Working example flow (one consistent reservation) | `examples/*.example.json` |
| Runnable server + agent client to copy semantics from | `reference/typescript/` |
| The test you must pass | `conformance/validate.mjs` |

If spec prose and a schema disagree, the **schema wins for wire shape** and
`spec/CANONICALIZATION.md` wins for signed bytes. If two spec documents
disagree, stop and file an ambiguity report (`.github/ISSUE_TEMPLATE/`)
instead of guessing — ambiguity is a spec bug.

## Ground rules (never violate, at any level)

1. **Never auto-approve.** Approval is the user's act, bound to one
   `commitment_hash`, single-use. Your server verifies approvals; it never
   creates, widens, or reuses them, and never overwrites the approver's
   signature.
2. **Never take raw credentials.** No card numbers, passwords, or raw user
   identity in any Merchant Agent Protocol object. Payment authorization carries token
   references only; users are pseudonymous IDs unless a capability's
   declared `data_required` says otherwise.
3. **Quotes are binding.** A signed quote's price/terms are honored until
   `expires_at`. Repricing after approval is a conformance failure and,
   under the draft liability defaults, the business's loss. Note the
   limit: "binding" is a protocol/conformance commitment — whether a
   signed quote is a legally enforceable offer (and approval a legal
   acceptance) by jurisdiction is still open legal review
   (`spec/PAYMENTS-AND-LIABILITY.md` §10), not legal advice. Tell the
   business owner exactly that; don't sell the quote as a court-tested
   contract.
4. **Executed amount never exceeds the approved cap.** Enforce
   `payment.amount_cap` at execute; reject, don't partially charge, on
   mismatch.
5. **Idempotency on every mutating operation.** Same key + same payload →
   same result; same key + different payload → `409`-class
   `merchant-agent-protocol.validation.*` error. Never double-execute on retry.
6. **Data minimization.** Collect only fields declared in the capability's
   `data_required`, each with purpose and retention. Demanding more at
   quote time is a failure.
7. **Conversation cannot expand consent.** Any chat/support channel may
   advise or negotiate; commitments still go through
   Quote → Approve → Execute.
8. **Errors are data.** Every error response is the unwrapped taxonomy
   object `{code: "merchant-agent-protocol.<category>.<name>", category, message, retryable,
   occurred_at}` (`schemas/error.schema.json`). Categories: `validation`,
   `consent`, `payment`, `capacity`, `policy`, `transient`,
   `business_fault`, `agent_fault`.
9. **Integers only in signed objects.** Money is `{amount_minor, currency}`
   (ISO 4217 minor units). No floats anywhere a signature or hash covers.
10. **Don't claim a level you haven't passed.** A conformance claim is
    "L3, validator <version>, verified <date>" from a fresh validator run
    — never a bare "Merchant Agent Protocol certified", never self-declared.

## Step 0 — Survey the business (before any code)

Answer these from the codebase and, where needed, the business owner.
Write the answers into your report (`kit/report-template.md`) — they drive
every later choice.

1. **What can an agent do here?** List candidate actions (search, quote,
   reserve/book, order, modify, cancel, refund, support, subscribe…).
   For each: existing internal API/service? Pricing source of truth?
   Inventory/capacity constraint? Cancellation/refund policy as actually
   practiced (not as marketed)?
2. **Domain and identity.** Production domain the discovery document will
   live on; legal name; service areas; human fallback URL and support
   contact. If a platform/SaaS hosts many businesses, note the delegation
   model (`spec/TRUST-AND-IDENTITY.md` §1.4): liability stays with the
   business even when the platform signs.
3. **Money.** Does the action take payment, a hold/deposit, or nothing?
   Which provider/rails (card wallet, bank, escrow, invoice, AP2 mandate)?
   Capture timing and refund SLA you can actually meet.
4. **Data.** Per action, the minimum user fields truly required, purpose,
   retention days. Flag anything currently collected "just in case" — it
   does not go in `data_required`.
5. **Abuse surface.** Scarce inventory? No-show cost? Rate limits you can
   enforce; proof-of-intent needed (none / approval / payment hold /
   deposit — `spec/TRUST-AND-IDENTITY.md` §6.2).
6. **Existing agent surface.** PAP `poppy.json`, MCP server, OpenAPI?
   Merchant Agent Protocol runs over PAP sessions and can be bridged to MCP
   (`adapters/pap/`, `adapters/mcp/`); it does not replace them. Note
   what exists so discovery documents agree on identity.
7. **Sandbox.** A test mode / test capability with test payment
   instruments. The validator transacts for real against the endpoint you
   give it (books, then cancels) — you need somewhere safe to point it.

**Stop conditions.** No stable domain, no pricing source of truth, or no
one who can state the cancellation policy → implement L1 only and report
why. Do not invent prices, policies, or legal names.

## Step 1 — Choose conformance level and profile

Levels are cumulative (`spec/DISCOVERY-AND-VERIFICATION.md` §6):

| Level | Claim | You implement |
|---|---|---|
| **L1 Discoverable** | Agents can find and verify you | Signed `/.well-known/merchant-agent-protocol.json`, typed capability list, taxonomy errors |
| **L2 Quotable** | Agents can get binding offers | + Quote with `commitment_hash`, approval verification (wrong-hash rejected) |
| **L3 Transactable** | Agents can complete deals | + Idempotent execute, payment bound to hash+cap, signed receipt, status polling |
| **L4 Full lifecycle** | Agents can manage deals after | + Modify/cancel/refund/dispute on the receipt, signed lifecycle events/webhooks, key rotation |

Pick the **lowest level that is honestly useful**, ship it, then climb.
Default recommendation: L3 for appointment/reservation businesses (the
Draft 0.1 wedge), L1–L2 if payments or inventory aren't ready.

**Vertical profile:** if a profile exists for the vertical (e.g.
restaurant reservations), claim "L3 + `<profile>` v0.1". Profiles add
schemas/policies; they never weaken core consent, identity, or receipt
rules (`spec/CORE.md` §13). If none exists, implement core only and say so.

Record the target in the report before coding: level, profile, capabilities
in scope, capabilities explicitly out of scope.

## Step 2 — Keys and the discovery document (L1)

Full custody guidance (generation, storage, rotation, revocation,
compromise playbook, gateway delegation): **`docs/KEY-CUSTODY.md`** in
this repo (`../docs/KEY-CUSTODY.md` relative to this kit). The private
key *is* the business identity — anyone holding it can issue binding
quotes and receipts in the business's name. Apply that document, not
just the summary below.

1. **Generate an Ed25519 keypair outside the repo** (required-to-verify
   algorithm; `ES256`/`RS256` permitted by schema), on a machine the
   business controls or inside its KMS/HSM. Name it with a rotatable,
   dated, unique `key_id`, e.g. `<business>-2026-01`; never reuse a
   `key_id` for a different keypair. Put the private half in exactly one
   custody pattern, strongest first:
   - **KMS/HSM** (preferred): key generated in AWS/GCP/Azure KMS or a
     PKCS#11 HSM, never leaves it; server calls `Sign`; IAM limited to
     sign/get-public-key on that one key.
   - **Secret-manager env var**: injected at deploy time (reference
     servers read `MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM`) from the platform secret store —
     never a committed `.env`, Dockerfile, CI log, or shell profile.
   - **Key file**: `MERCHANT_AGENT_PROTOCOL_KEY_FILE` pointing outside the repo and web root
     (e.g. `~/.merchant-agent-protocol-keys/<business>-2026-01.pem`), mode **0600** in a
     0700 directory, owned by the service user. Group/world-readable =
     treat as exposed.
   Never in the repo, never in the discovery document, never in logs or
   chat. The root `.gitignore` covers `*.pem`/`*.key`/`.merchant-agent-protocol-keys/`/
   `*-key.json`, but still check `git status` and run secret scanning —
   a key that ever lands in git history is compromised, not just
   misplaced. Ephemeral per-process keys are dev/demo only.
2. **Publish** `signing_keys[]` in the discovery document as
   `{key_id, algorithm, public_key, use, status, valid_from, valid_until}`,
   where `public_key` is **base64url raw key bytes** (Ed25519: the 32 raw
   bytes, JWK `x`) — no PEM, no JWK document on the wire. Statuses:
   `pending` (published ≥7 days pre-activation, never signs/verifies),
   `active` (signs live discovery/quotes), `retiring`/`retired`
   (archival receipt/event verification only, signed body
   timestamp ≤ `valid_until`, never `signature.signed_at`), `revoked` (archival only before `revoked_at`, with
   `revocation_reason` one of `compromise|loss|superseded|cessation`).
3. **Build the discovery document** per `schemas/discovery.schema.json`,
   modeled on `examples/discovery.example.json`: `merchant_agent_protocol_version`,
   `protocol_versions`, `business{legal_name, display_name, domain,
   service_areas}`, top-level `signing_keys`, `endpoints{capabilities,
   actions, …}` (HTTPS), `supported_action_types`, `vertical_profiles`,
   `conformance_level` (only what you've passed — start at your target
   only after Step 6), `policies{data_use_url, agent_conduct_url,
   retention_days, rate_limits}`, `verification_claims` (unsigned claims
   are self-asserted; don't overstate), `human_fallback{url,
   support_email}`, `updated_at`.
4. **Sign it** (Step 5 rules) and serve at
   `GET /.well-known/merchant-agent-protocol.json` on the business's own domain.
   Domain in the document must match the serving domain.
5. **Plan rotation and revocation now** (`docs/KEY-CUSTODY.md`):
   publish the successor as `pending` at least 7 days before activation,
   then mark it `active` and the predecessor `retiring` (later `retired`)
   with `valid_until` at the switch — 7-day overlap per
   `spec/TRUST-AND-IDENTITY.md` §1.3. Keep retired/revoked **public**
   keys published at least the dispute window (≥400 days recommended),
   destroy retired/revoked **private** halves, keep an encrypted,
   inventoried backup (or a published `pending` standby), and rehearse
   the revocation drill: replacement key from clean custody, discovery
   republished with `revoked` + `revoked_at` + `revocation_reason`
   signed by a different active key, registries/gateways notified.
   Document custody, rotation schedule, and revocation path in the
   report (Step 7). If a gateway signs for the business, one delegate
   keypair per tenant, delegation declared in the business-signed
   discovery document — never a shared gateway key.

## Step 3 — Capabilities (L1–L2)

Serve `GET <endpoints.capabilities>` returning typed capabilities per
`schemas/capability.schema.json`, modeled on
`examples/capability.example.json` and the reference server's
`appointment.reserve`:

- `capability_id` (stable, namespaced: `restaurant.reserve_table`),
  `version`, `action_type`, `title`, `description`, `business` ref.
- `input_schema` / `output_schema`: real JSON Schemas — agents generate
  requests from these. Tight types, required fields, bounds.
- `pricing{model, currency, notes}`, `commitment{binding_quote,
  hold_duration_seconds, cancellation_policy}` — the policy text users
  will be held to; use the real one from Step 0.
- `approval_requirement` (e.g. `user_approval`), `data_required[]`
  (`{field, purpose, required, retention_days}` — minimum set only),
  `idempotency{required, key_ttl_seconds}`, `rate_limits`, `sla`,
  `error_codes` you can actually emit, `vertical_profiles`.
- Objects are closed (`additionalProperties: false`): additions go in
  `extensions` under a reverse-domain key. For validator compatibility,
  include a harmless example input:
  `example_input` under any reverse-domain extension (your own namespace
  is fine; the reference examples use
  `io.github.jingyao1991.merchant-agent-protocol.reference`) with a valid, sandbox-safe input
  (the validator and inspector quote with it).

## Step 4 — Quote → Approve → Execute → Receipt (L2–L4)

Implement under `endpoints.actions` (reference layout; keep these shapes
whatever your routing):

```
POST /merchant-agent-protocol/actions/quote            → signed binding quote        (L2)
POST /merchant-agent-protocol/actions/approve          → approval recorded           (L2)
POST /merchant-agent-protocol/actions/execute          → signed receipt              (L3)
GET  /merchant-agent-protocol/actions/receipts/:id     → signed receipt              (L3)
GET  /merchant-agent-protocol/actions/status/:receiptId→ status + lifecycle events   (L4)
POST /merchant-agent-protocol/actions/cancel           → signed cancellation receipt (L4)
POST /merchant-agent-protocol/actions/dispute          → dispute evidence bundle     (L4)
```

**Quote** (`schemas/quote.schema.json`, `examples/quote.example.json`):
UUID `quote_id`, `capability_id`, `parameters` (echo the validated input),
`price{amount_minor, currency}`, `line_items[]` (`unit_amount`/`amount`,
minor units, summing to price), `terms{summary, cancellation_policy, …}`,
`data_required`, `payment{required, methods, amount_cap, timing}`,
`expires_at` (future; hold inventory until then if you declared a hold),
`status: "quoted"`. Compute `commitment_hash`, then sign (Step 5).
Validate input against the capability's `input_schema` first; capacity
failures are `merchant-agent-protocol.capacity.*`, not 500s. Demand no user data beyond
`data_required` at this stage.

**Approve** (`schemas/approval.schema.json`): accept the agent-signed
approval object; verify (a) `commitment_hash` equals a live quote's hash —
mismatch → reject `merchant-agent-protocol.consent.commitment_hash_mismatch`; (b) quote not
expired; (c) approval `single_use: true`, nonce not seen before,
`expires_at` ≤ quote expiry; (d) scope covers the quote (max amount ≥
price, data fields ⊆ declared); (e) payment authorization, if present, is
bound to the **same** hash with cap ≥ price, token references only.
Record the approval **with the approver's signature intact**. Approval is
not execution: no charge, no booking yet beyond the declared hold.

**Execute** (L3): require an idempotency key (missing →
`merchant-agent-protocol.validation.missing_idempotency_key`). Re-verify approval + payment
binding, then perform the business action exactly once: write-ahead the
idempotency key before side effects, so a timeout leaves a resolvable
record, not a duplicate (`spec/MULTIPARTY-AND-FAILURE.md` §6–§7 — unknown
outcome is resolved by same-key retry / outcome query, never fresh-key
retry). Charge/hold only within the approved cap; auto-release/refund on
failed execution. Replay with same key+payload returns the **identical**
receipt; same key, different payload → error.

**Receipt** (`schemas/receipt.schema.json`): UUID, `status`
(`completed`/`cancelled`/…), `commitment_hash` equal to the approved
quote's, `amount_charged`, `outcome{summary, details}`, `references`
(confirmation code etc.), `terms_snapshot`, `dispute{window_ends_at,
route_url}`. Sign it. Retrievable by ID; follow-ups reference `receipt_id`.

**L4 lifecycle:** status polling is the reliability floor; signed,
hash-chained lifecycle events (`schemas/lifecycle-event.schema.json`:
sequence + `previous_event_hash`; `quote.issued → approval.recorded →
execution.completed → receipt.issued`, `cancellation.completed`, …) with
webhook subscription/retry/replay per `spec/EVENTS-AND-LIFECYCLE.md`.
Cancel is idempotent and issues a signed cancellation receipt; refunds
follow the state machine in `spec/PAYMENTS-AND-LIABILITY.md` §5 (auto-approve
inside the free-cancel window). Dispute returns the evidence bundle
(`schemas/dispute-evidence.schema.json`): discovery version/hash relied on
+ embedded signed quote/approval/receipt/events.

**Multi-party** (only if the profile needs it): roles, per-share approval
bound to `commitment_hash + share_id`, completion policy declared in the
quote (`all_or_nothing` default) — `spec/MULTIPARTY-AND-FAILURE.md` Part A.

## Step 5 — Canonicalization and signing (get this exactly right)

Normative source: `spec/CANONICALIZATION.md`. Summary — implement, then
prove against the test vector before anything else:

- **Canonical form:** RFC 8785 (JCS) restricted to the signed-object
  subset: UTF-8; object keys sorted lexicographically **by UTF-16 code
  unit**, recursively; arrays in order; no whitespace; minimal string
  escaping (only `"`, `\`, U+0000–U+001F); **integers only** (no floats,
  `-0` → `0`); `true`/`false`/`null`. Byte-identical to JCS on this subset.
- **Signature:** top-level `signature{algorithm, key_id, value, signed_at}`,
  `value` base64url, computed over the canonical document **with the
  `signature` field removed**. It covers every other field; adding or
  changing any field invalidates it.
- **`commitment_hash`** = `{"algorithm":"sha-256","value":<lowercase hex>}`
  where value is SHA-256 of the canonical quote with **`signature` and
  `commitment_hash` both removed**. Then sign the quote *including*
  `commitment_hash`. Lifecycle `event_hash` is analogous.
- **Test vector:** the quote fragment in `spec/CANONICALIZATION.md` §1 must
  hash to
  `0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8`.
  If yours differs, your canonicalizer is wrong — fix it before proceeding.
  Common causes: locale-aware key sorting, float formatting, escaping
  non-ASCII, signing with `signature` still present.
- Reference code to mirror: `reference/typescript/src/protocol.ts`
  (canonical JSON, hashing, Ed25519 via `node:crypto`). In other
  languages, use a JCS library plus the integer-only restriction, and
  verify with the test vector + `tools/validate_live.py`.

## Step 6 — Validate, fix, re-validate

Run this sequence as-is from the **Merchant Agent Protocol repo root** (Node ≥ 22.6; the
demo runs in about a second). It is copy-paste safe: step 1 runs in a
subshell so it does not strand your shell in `reference/typescript/`
for the validator commands after it — the old `cd … && bash demo.sh`
form broke exactly that.

```bash
# 0. Schemas/examples sanity (from Merchant Agent Protocol repo root)
python3 tools/validate_schemas.py            # expect 22/22

# 1. Reference demo — see green before debugging your own server
#    (subshell: your working directory stays at the repo root)
(cd reference/typescript && bash demo.sh)    # client lifecycle + validator 31/31 at L4

# 2. Your server, sandbox first (validator books then cancels for real).
#    Point BASE_URL at your sandbox; L3 = your target level from Step 1.
BASE_URL=http://127.0.0.1:8787
node conformance/validate.mjs "$BASE_URL" --require L3
node conformance/validate.mjs "$BASE_URL" --require L3 --json > report.json

# 3. Full schema validation of every live response
python3 tools/validate_live.py "$BASE_URL"   # expect all checks pass (38/38 vs reference)
```

The validator (31 checks, zero dependencies, shares no code with the
reference server) checks, cumulatively: L1 signed discovery + identity +
endpoints + policies; L2 typed capabilities, binding quote, hash/signature
verification, **wrong-hash approval rejected**, correct approval accepted
with signature intact; L3 execute + receipt matching quote, idempotent
replay, taxonomy errors, missing-idempotency-key rejected; L4 status with
signed events, dispute bundle, idempotent signed cancel. Exit code 0 only
if the achieved level meets `--require` — wire it into CI.

**Fix loop:** read the failing check name first — it names the broken
promise (e.g. "approval with wrong commitment hash is rejected"). Fix the
semantics, not the test. Never special-case the validator's requests,
user-agent, or example input; that is conformance fraud and the report
must say if you were tempted. Re-run until green at your target level,
then run `--require` one level above to see the gap list for next time.

Also self-test the adversarial cases the validator samples
(`spec/DISCOVERY-AND-VERIFICATION.md` §7): replayed execute, reused/
tampered approval, tampered quote price, expired quote, over-cap payment
authorization, malformed requests → taxonomy errors, rate-limit behavior
as declared (429 + reason, no shadow-bans).

## Step 7 — Report and hand off

Fill in `kit/report-template.md` and check progress against
`kit/checklist.md`. The report must state, plainly:

- Target vs achieved level/profile, validator version, date, full
  pass/fail output (attach `--json`), `validate_live.py` result.
- Capabilities implemented / deferred, and why.
- Key management: where the private key lives, rotation/revocation plan.
- Money path actually exercised (sandbox vs live, rails, capture timing,
  refund SLA) and what remains simulated.
- Data collected per capability vs declared `data_required`.
- Known gaps, spec ambiguities hit (file them upstream), and the honest
  Draft 0.1 caveat: no adopters yet, breaking changes expected, pin
  `0.1`, re-validate on every spec/validator release.
- Only now set `conformance_level` in the discovery document to the level
  actually passed, re-sign, and re-run the validator against production
  **only if** its book-then-cancel side effect is acceptable there;
  otherwise claim the sandbox-verified level and say so.

## Anti-patterns (seen in every protocol rollout — don't)

- Signing with a framework's default JSON serializer (key order, floats,
  unicode escaping) instead of the canonical form.
- Treating a PAP/OAuth session, a chat message, or `user_confirmed: true`
  as consent. Consent is the hash-bound approval object, nothing else.
- "Quote" endpoints that return estimates the business won't honor.
- Charging first and reconciling to the cap later.
- Collecting name/email/phone at quote stage "for later".
- Ephemeral per-process signing keys in production (fine for the
  reference demo; fatal for dispute evidence).
- Marketing a level before a fresh validator pass; badges expire —
  re-verify on a schedule and after every relevant deploy.
