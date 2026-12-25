# Cycle 23 review — dispute durability, key-use split, adversarial

Date: 2026-12-25. Same-author evidence only. **Draft 0.1, below proof
tier: zero adopters, zero unaffiliated implementations, payments
simulated, SDKs unpublished, nobody contacted, Gates A–D NOT passed.**
Nothing published/posted/contacted. CI sync held per maintainer
direction (remote ci.yml still lacks cycles 20–23 steps).

## Disputes / subscription audience (track A)
- Dispute state persisted (`dispute_opened` record, fsync before 201,
  snapshot-carried, TTL-evicted with receipt) on reference/seller/
  gateway; appointments has no durable state and refuses production.
- Signed subscription `audience` binding: present audience naming
  another business refused cross-business/cross-tenant before state
  creation; stored/echoed/preserved; absent = legacy unbound
  (residual: replayable inside ±5m freshness window).
  Evidence: cycle23-disputes 67/67.

## Key-use split / loopback (track B)
- Signing-key `use` enforced per purpose class
  (discovery|quote|receipt|event|grant; absent = all, unknown =
  nothing, restricted + unspecified = fail closed) across SDKs,
  adapters, validator, registry, kit, identity, reference.
  Single-signer servers publish active key with no `use` and refuse
  startup on a purpose-restricted active key; split-key flow proven.
- Loopback domain-binding exemption: exact localhost/127.0.0.1/::1
  only + signed `environment:"test"` required.
  Evidence: cycle23-keys 31/31.

## Adversarial (track C)
- Registry badge signed under active key id; discovery signer
  use/duplicate-id/expiry-agreement refused; active-key `valid_until`
  bounded in identity/reference verifiers; voided authorization ids
  and grant spent-cap survive retention sweeps; subscription delete
  cancels pending deliveries (reference/seller); SDK grant-builder
  expiry normalization; validator + SDK event-chain/binding checks
  (dropped/reordered/duplicated events, foreign receipt/cancel/
  dispute evidence refused).
  Evidence: cycle23-adversarial 25/25.

## Residuals ranked
- Legacy unbound subscription bodies; voided-id set growth bound;
  event-chain prefix-drop undetectable by design (retention);
  broad loopback in callback/guarded-fetch local modes; Sybil/flood,
  validator no-flood; true multi-signer deployment.
- P0 unchanged: no independent implementation/review, simulated
  payments, no real approval, identity not live, hygiene, registry
  prototype. Distribution remains binding constraint.

## Verification
Full local CI-step sweep 69/69 runnable (4 setup/pip skipped;
core-independent L3 25/34 each). Adversarial 303/303, error registry
202/202, TS 123/123, Python 196/196.
