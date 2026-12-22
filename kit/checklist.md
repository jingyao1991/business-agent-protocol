# Merchant Agent Protocol Implementation Checklist (Draft 0.1)

Companion to [SKILL.md](SKILL.md). Check items only when verified, not when
intended. Level sections are cumulative: L3 requires every L1 and L2 item.
Record evidence (command output, URLs, dates) in
[report-template.md](report-template.md), not here.

## 0. Survey and decision

- [ ] Business owner told: Draft 0.1, no adopters yet, breaking changes
      expected, implement behind flag/separate routes, pin version `0.1`
- [ ] Candidate actions listed, each mapped to existing internal
      API/service and pricing source of truth
- [ ] Cancellation/refund policy as actually practiced, written down
- [ ] Production domain, legal name, service areas, human fallback URL,
      support contact confirmed (not invented)
- [ ] Money path decided: none / hold / deposit / charge; provider/rails;
      capture timing; refund SLA the business can meet
- [ ] Per-action minimum data fields, purpose, retention days decided
- [ ] Abuse surface assessed: scarce inventory, no-show cost, rate limits,
      proof-of-intent level
- [ ] Existing PAP/MCP/OpenAPI surface inventoried; identity consistent
      across discovery documents
- [ ] Sandbox/test mode with test payment instruments available for the
      validator (it books, then cancels, for real)
- [ ] Target conformance level + vertical profile chosen and recorded,
      with out-of-scope capabilities named

## 1. Foundations (all levels)

- [ ] Canonical JSON implemented per `spec/CANONICALIZATION.md`
      (UTF-16-code-unit key sort, no whitespace, integers only)
- [ ] Test vector verified:
      `0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8`
- [ ] Signing = canonical document minus `signature`;
      `signature{algorithm, key_id, value (base64url), signed_at}`
- [ ] `commitment_hash` = SHA-256 hex of canonical quote minus
      `signature` and `commitment_hash`; quote then signed including hash
- [ ] Money always `{amount_minor, currency}`; no floats in signed objects
- [ ] Error responses always unwrapped taxonomy objects
      `{code: "merchant-agent-protocol.<category>.<name>", category, message, retryable,
      occurred_at}` — including malformed-request paths
- [ ] Objects closed; additions only under reverse-domain `extensions`
- [ ] No raw credentials or raw user identity accepted or stored

## 2. L1 — Discoverable

- [ ] Ed25519 keypair generated; private key in secret manager, not repo
- [ ] Rotatable `key_id`; rotation overlap + revocation plan documented
- [ ] `GET /.well-known/merchant-agent-protocol.json` on the business's own domain,
      domain field matches serving domain
- [ ] Discovery document schema-valid (`schemas/discovery.schema.json`):
      versions, business identity, top-level `signing_keys` (base64url raw
      `public_key`), HTTPS endpoints, action types, policies, human
      fallback, `updated_at`
- [ ] Discovery document signed; signature verifies against published key
- [ ] `verification_claims` honest (unsigned = self-asserted)
- [ ] Capability list retrievable; every capability typed: input/output
      JSON Schemas, pricing, commitment, approval requirement,
      `data_required` (minimum set), idempotency, rate limits, error codes
- [ ] Validator-safe `example_input` under a reverse-domain extension (own namespace fine), sandbox-safe

## 3. L2 — Quotable

- [ ] `POST …/quote` validates input against capability `input_schema`
- [ ] Quote schema-valid: UUID, `parameters` echo, exact `price`,
      `line_items` summing to price, terms + cancellation policy,
      `data_required`, `payment{required, methods, amount_cap, timing}`,
      future `expires_at`, `status: "quoted"`
- [ ] Declared hold actually held until expiry; quote honored until expiry
- [ ] No user data demanded beyond `data_required` at quote stage
- [ ] `POST …/approve` verifies: hash matches live quote, quote unexpired,
      `single_use`, nonce unseen, approval expiry ≤ quote expiry, scope
      covers price/data, payment authorization bound to same hash + cap,
      token references only
- [ ] Wrong-hash approval rejected with `merchant-agent-protocol.consent.*`
- [ ] Recorded approval keeps approver signature intact (never overwritten)
- [ ] Approval alone charges/books nothing beyond the declared hold

## 4. L3 — Transactable

- [ ] `POST …/execute` requires idempotency key; missing key rejected
      (`merchant-agent-protocol.validation.missing_idempotency_key`)
- [ ] Idempotency key written ahead of side effects; same key+payload →
      identical receipt; same key, different payload → error
- [ ] Approval + payment binding re-verified at execute; executed amount
      never exceeds approved cap; mismatch rejected, not partially charged
- [ ] Failed execution auto-releases hold / refunds; unknown outcome
      resolvable by same-key retry / outcome query (never fresh-key retry)
- [ ] Receipt schema-valid and signed: status, `commitment_hash` = approved
      quote's, `amount_charged`, outcome, references, terms snapshot,
      dispute window + route
- [ ] Receipt retrievable by ID; signature verifies
- [ ] Status polling works (reliability floor)

## 5. L4 — Full lifecycle

- [ ] Cancel idempotent; issues signed cancellation receipt; status
      reflects cancellation; refund per declared policy (auto-approve
      inside free-cancel window)
- [ ] Modify/refund/dispute operate on the receipt, not support tickets
- [ ] Dispute returns evidence bundle: discovery version/hash + embedded
      signed quote/approval/receipt/events
- [ ] Signed, hash-chained lifecycle events (sequence,
      `previous_event_hash`) for quote/approval/execution/receipt/cancel
- [ ] Webhook subscription, retry, replay, ordering/dedup per
      `spec/EVENTS-AND-LIFECYCLE.md`
- [ ] Support/conversation channel (if any) cannot expand consent
- [ ] Multi-party roles/shares/completion policy (if profile requires)
- [ ] Abuse/reputation policies enforced as declared; rate limits return
      429 + reason, no shadow-bans
- [ ] Key rotation demonstrated without breaking verification of old
      receipts; retired keys verifiable ≥ dispute window

## 6. Verification

- [ ] `python3 tools/validate_schemas.py` → 22/22 (from Merchant Agent Protocol repo root)
- [ ] Reference demo seen green (Node ≥ 22.6, ~1s):
      `(cd reference/typescript && bash demo.sh)` — subshell, so later
      validator commands still run from the repo root
- [ ] `node conformance/validate.mjs <sandbox-url> --require <target>`
      → exit 0; `--json` report saved
- [ ] `python3 tools/validate_live.py <sandbox-url>` → all checks pass
- [ ] Adversarial self-tests: replayed execute, reused/tampered approval,
      tampered quote, expired quote, over-cap payment authorization,
      malformed requests, declared rate limits
- [ ] No validator special-casing (requests, user-agent, example input)
- [ ] Validator wired into CI; re-run on deploy and on spec/validator
      releases; badge/claim expiry tracked
- [ ] Production validator run only if book-then-cancel side effect is
      acceptable there; otherwise sandbox claim stated as such

## 7. Claim and hand off

- [ ] `conformance_level` in discovery set to level actually passed,
      document re-signed, validator re-run after the change
- [ ] Claim phrased "L<level> [+ profile v0.1], validator <version>,
      verified <date>" — never bare "Merchant Agent Protocol certified"
- [ ] Report completed from `kit/report-template.md`, including gaps,
      simulated parts, and Draft 0.1 caveats
- [ ] Spec ambiguities encountered filed upstream as ambiguity reports
- [ ] Owner knows: re-validate on every spec release; legal review of
      liability defaults still open (`spec/PAYMENTS-AND-LIABILITY.md` §10)
