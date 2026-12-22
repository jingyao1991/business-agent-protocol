# Merchant Agent Protocol Implementation Report

> Copy this file, fill every section, delete guidance in italics. An honest
> report with named gaps is a successful outcome; an inflated level claim is
> not. Companion: [SKILL.md](SKILL.md), [checklist.md](checklist.md).

## Summary

- **Business:** _legal name, display name, domain_
- **Implemented by / date:** _agent or human, date_
- **Merchant Agent Protocol version pinned:** `0.1` _(Draft 0.1 — no adopters yet at time of
  writing; breaking changes expected before 1.0)_
- **Target:** _L1/L2/L3/L4 [+ vertical profile + version]_
- **Achieved:** _level actually passed, or "not yet passing"_
- **Claim (exact wording to publish):** _e.g. "L3 + restaurant-reservations
  profile v0.1, validator <version>, verified <date>, sandbox" — never a
  bare "Merchant Agent Protocol certified"_
- **Endpoints:** _discovery URL, capabilities URL, actions base URL;
  sandbox vs production for each_

## 1. Survey findings

_What the business does, candidate actions found, existing internal APIs
and pricing source of truth, cancellation/refund policy as practiced,
existing PAP/MCP/OpenAPI surface, sandbox availability. Name anything the
owner could not confirm — do not paper over it._

| Action | Internal API/service | Pricing source | Capacity constraint | In scope? |
|---|---|---|---|---|
| _reserve_ | | | | |

## 2. Scope decision

- **Level/profile chosen and why:** _lowest honestly useful level_
- **Capabilities implemented:** _capability_id list_
- **Explicitly deferred / out of scope, and why:**
- **Stop conditions hit (if any):** _e.g. no stable domain → L1 only_

## 3. Identity and keys

- **Algorithm / key_id:** _Ed25519 / e.g. `bistro-2026-01`_
- **Private key storage:** _secret manager name; confirm not in repo_
- **Rotation plan:** _overlap window, retired-key retention ≥ dispute
  window, revocation path_
- **Delegation (if platform-hosted):** _who signs, liability stays with
  business — confirm owner understands_
- **Verification claims published:** _and which are merely self-asserted_

## 4. Capabilities and data

| capability_id | approval | data_required (field: purpose, retention) | rate limit | proof of intent |
|---|---|---|---|---|
| | | | | |

- **Data collected beyond `data_required`:** _must be "none", or explain_
- **Raw identity/credentials:** _confirm none accepted or stored_

## 5. Money path

- **Mode:** _none / hold / deposit / charge; provider and rails_
- **Capture timing / refund SLA:** _as declared in quotes; as actually met_
- **Cap enforcement:** _where `amount_cap` is checked at execute_
- **Exercised in:** _sandbox test instruments / live — state plainly what
  is still simulated_
- **Failure behavior:** _auto-release/refund on failed execution, unknown-
  outcome resolution path_

## 6. Verification evidence

_Attach full outputs; summaries without evidence don't count._

- **Canonicalization test vector:** _pass/fail —
  `0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8`_
- **`tools/validate_schemas.py`:** _e.g. 22/22_
- **Conformance validator:** _command, base URL (sandbox/production),
  `--require` level, exit code, checks passed/total, validator version,
  date; attach `--json` output_
- **`tools/validate_live.py`:** _checks passed/total_
- **Adversarial self-tests:** _replayed execute, reused/tampered approval,
  tampered quote, expired quote, over-cap authorization, malformed
  requests, rate limits — result each_
- **One level above target:** _gap list from `--require L<target+1>`_
- **CI:** _validator wired in? re-run triggers? claim/badge expiry date?_

## 7. Gaps, risks, and open questions

- **Known gaps vs claimed level:** _must be empty for a level claim;
  otherwise lower the claim_
- **Simulated / stubbed parts:** _approval surface, payments, persistence,
  OAuth linking, events…_
- **Spec ambiguities encountered:** _link ambiguity reports filed upstream_
- **Legal/compliance:** _liability defaults are draft and not legal advice
  (`spec/PAYMENTS-AND-LIABILITY.md` §10); owner review status_
- **Operational risks:** _key compromise response, quote-hold inventory
  exposure, abuse/no-show economics_

## 8. Hand-off

- **Discovery `conformance_level` updated + re-signed:** _yes/no, date,
  validator re-run after change_
- **Production validator run:** _done / not done because book-then-cancel
  side effect unacceptable; claim basis stated_
- **Re-validation schedule:** _on deploy, on spec/validator release, badge
  expiry_
- **Next steps to next level:** _from the gap list in §6_
- **Owner sign-off:** _name, date, Draft 0.1 caveats acknowledged_
