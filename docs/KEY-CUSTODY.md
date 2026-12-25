# Signing-key custody

How a business (or a gateway/registry acting for one) generates, stores,
rotates, and revokes the Ed25519 keys that sign Merchant Agent Protocol discovery documents,
quotes, receipts, and lifecycle events.

The rule everything else follows from: **the private key is the business
identity.** Anyone holding it can issue binding quotes and receipts in the
business's name. Treat it like a payment-signing key, not like an API key
you can rotate casually — and never like a config value that lives in the
repo.

Normative background: `spec/TRUST-AND-IDENTITY.md` §1.3 (key lifecycle),
`schemas/discovery.schema.json` (`signing_keys[]`). Revocation
deadlines are the single normative table in
`spec/GRANTS-AND-REVOCATION.md` §5.1: publish the revocation
immediately on suspected compromise; verifiers reject
at/after-`revoked_at` signatures on seeing the update, bounded by the
1-hour discovery-cache rule.

## Key lifecycle and what verifiers accept

| `status` | May sign new live docs (discovery, quote)? | Verifies archival docs (receipt, lifecycle event)? |
|---|---|---|
| `pending` | No | No — published ahead of activation so agents can cache/pin it; it must not sign yet |
| `active` | Yes | Yes |
| `retiring` | No | Yes, if signed body timestamp ≤ `valid_until` (when `valid_until` is published) |
| `retired` | No | Yes, if signed body timestamp ≤ `valid_until` (when `valid_until` is published) |
| `revoked` | No | Only if signed body timestamp is strictly before `revoked_at`; a revoked key with no `revoked_at` verifies nothing |

Unknown statuses verify nothing. The SDKs (`isKeyUsableForDocument` /
`is_key_usable_for_document`) and the conformance validator enforce exactly
this table, resolving the key by the document's `signature.key_id` — a
document signed by a retiring key is rejected as a live document even if
some other key in `signing_keys[]` is active.

Keep `retiring`/`retired`/`revoked` **public** keys published in discovery
(or key history) for at least the dispute window of every receipt signed
with them — recommended ≥ 400 days. Deleting the public key makes old
receipts unverifiable and loses disputes by default. The private half of a
retired key, by contrast, should be destroyed once it can no longer sign
anything new (see rotation below); a revoked private key should be
destroyed immediately after revocation is published.

## Generating keys

- Generate **outside the repository**, on a machine you control, or inside
  your KMS/HSM so the private key never exists as a file at all.
- Use a rotatable, dated `key_id`, e.g. `<business>-2026-01`. Never reuse
  a `key_id` for a different keypair, and never publish two entries with
  the same `key_id` (verifiers reject ambiguous key sets).
- Ed25519 is the required-to-verify algorithm. Generate with a standard
  tool, e.g. `openssl genpkey -algorithm ed25519`, your platform KMS, or
  the SDK keypair helpers — then move the private half straight into
  custody (below). Do not generate production keys in CI logs, chat
  transcripts, notebooks, or a shell whose history is synced anywhere.
- Publish only the public half: `signing_keys[]` entries are
  `{key_id, algorithm, public_key, use, status, valid_from, valid_until}`
  with `public_key` as base64url raw key bytes (Ed25519: the 32 raw
  bytes). No PEM, no JWK document, and obviously no private material in
  the discovery document.
- `use` is a signing-purpose restriction (cycle 23): absent means the
  key may sign every class (discovery, quote, receipt, event, grant);
  present (`"discovery" | "quote" | "receipt" | "event" | "grant"`)
  means only that class verifies. A single key signing everything
  MUST be published with no `use` — never label it `use: "discovery"`.
  Split keys per class only with a deployment that actually signs
  each class with its own key; the in-repo single-signer servers
  refuse a purpose-restricted active key at startup rather than
  widening it.

## Where the private key lives

Pick the strongest option your deployment supports, in this order:

### 1. KMS / HSM (preferred)

The key is generated inside AWS KMS, GCP Cloud KMS, Azure Key Vault, or a
PKCS#11 HSM and never leaves it; the server calls the KMS `Sign` API.
Custody benefits: no key file to leak, per-key IAM/audit logs, and
revocation is an IAM change. Costs: a network call per signature (cache
the signed discovery document; quotes/receipts are low-volume) and
provider lock-in of the signing path. Restrict the IAM principal to
`Sign`/`GetPublicKey` on that one key — not key creation, deletion, or
export — and alert on use from unexpected principals or regions.

### 2. Secret manager injected as an environment variable

The reference/seller/registry servers accept a PEM via
`MERCHANT_AGENT_PROTOCOL_PRIVATE_KEY_PEM` (registry: `REGISTRY_PRIVATE_KEY_PEM`). Inject it
from your platform's secret store (AWS Secrets Manager, GCP Secret
Manager, Vault, 1Password, your PaaS secret config) at deploy time:

- Never put the value in a committed `.env`, Dockerfile, Terraform state
  in the repo, CI variable printed in logs, or shell profile.
- Environment variables are visible to every process running as the same
  user and often end up in crash dumps and `/proc/<pid>/environ`. That is
  acceptable for a single-tenant server you operate; it is not a reason
  to prefer env over a file or KMS.
- Rotate the secret-store entry and the published key together (below);
  changing only one breaks signing or verification.

### 3. Key file on disk

`MERCHANT_AGENT_PROTOCOL_KEY_FILE` (gateway tenants: `GATEWAY_KEY_FILE`; registry:
`REGISTRY_KEY_FILE`) points at a key file outside the repo and outside
the web root:

```sh
mkdir -p ~/.merchant-agent-protocol-keys          # or /etc/<business>/keys, a mounted secret volume, …
chmod 700 ~/.merchant-agent-protocol-keys
# generate or copy the key in, then:
chmod 600 ~/.merchant-agent-protocol-keys/<business>-2026-01.pem
```

- Mode **0600**, owned by the service user, in a 0700 directory. If the
  file is group/world-readable, treat the key as exposed.
- Prefer a mounted secret volume (Kubernetes secret, systemd
  `LoadCredential=`, tmpfs) over a persistent disk image that gets
  snapshotted and copied around.
- Backups of the key file are copies of the business identity: encrypt
  them, access-log them, and include them in the compromise playbook.

Ephemeral per-process keys (generated at boot, gone at restart) are for
local development and demos only. In production they break key pinning,
make receipts unverifiable after a restart, and look exactly like a
domain takeover to agents that pinned your previous key.

## Never commit key material

- The repo root `.gitignore` covers `*.pem`, `*.key`, `.merchant-agent-protocol-keys/`,
  `*-key.json`, and similar patterns — but `.gitignore` is a seatbelt,
  not a guarantee: `git add -f`, renames, and files generated under other
  names all bypass it. Check `git status` before committing anything
  near key tooling, and run a secret scanner (gitleaks, trufflehog, or
  your platform's push protection) on the repo.
- If a private key ever lands in git history, a log, a ticket, or a chat,
  it is compromised — deleting the file or rewriting history does not
  un-expose it. Follow the compromise playbook below and rotate.
- Public keys, example discovery documents, and test vectors are fine to
  commit; they contain no private material. Keep test keys obviously
  test-only and never reuse them in production.

## Rotation (planned)

Rotate on a schedule (at least annually) and on staff/vendor changes
with key access. The 7-day overlap is what makes rotation invisible to
agents that cache or pin discovery documents:

1. **Generate** the successor keypair into custody (above), with a new
   dated `key_id`.
2. **Publish as `pending`** in the discovery document (still signed by
   the current active key) at least **7 days before activation**, with
   `valid_from` set to the planned activation time. Agents cache/pin the
   successor while the predecessor keeps signing.
3. **Activate**: mark the successor `active`, switch the server's signer
   to it, and mark the predecessor `retiring` with `valid_until` set to
   the activation moment (the last instant it was entitled to sign).
   Sign the updated discovery document with the successor. During the
   overlap both keys verify — live documents under the successor,
   archival documents under either within its bounds.
4. **Retire**: after the overlap (≥ 7 days) mark the predecessor
   `retired`, keep its public key published for the dispute window
   (≥ 400 days recommended), and destroy its private half once no
   in-flight flow can still need it. A retired private key kept "just in
   case" is pure liability: it can only forge backdated archival
   documents.
5. **Verify**: re-fetch your own discovery document, confirm the signer
   is the new active key, run the conformance validator, and confirm an
   old receipt still verifies under the retired key.

Do not rotate by silently swapping the key behind the same `key_id`, and
do not let the old and new private keys live in the same file/secret
longer than the overlap requires.

## Revocation drill

Rehearse this before you need it; the first revocation should not be the
first time anyone reads this section.

1. Generate/activate a replacement key (skip the 7-day pending period if
   the old key is compromised — speed beats smoothness).
2. Publish an updated discovery document marking the old key `revoked`
   with `revoked_at` (the moment of revocation, or the earliest moment
   compromise is suspected — earlier is safer for relying parties) and
   `revocation_reason`: `compromise` | `loss` | `superseded` |
   `cessation`. Sign the document with a *different* active key. If no
   uncompromised key exists, the revocation is asserted by domain
   control alone (new document over TLS) and agents downgrade trust
   accordingly — another reason to keep a standby key published as
   `pending` before you need it.
3. Remove the revoked private key from every server, secret store, and
   backup you can reach; destroy it. Rotate any credentials that shared
   its custody (same secret store, same host, same backup set).
4. Notify registries/gateways you are listed with and known agent
   platforms; ask them to re-fetch discovery and drop the revoked key.
5. Audit: list quotes/receipts signed by the revoked key, especially any
   with `signed_at` near/after the suspected compromise time. Those
   signatures remain cryptographically verifiable if they predate
   `revoked_at`, but they should be flagged in disputes.
6. Post-incident: record how the key was exposed, what else shared its
   custody, and what changed so the replacement key is not exposed the
   same way.

## Compromise playbook (suspected or confirmed)

Treat any of these as compromise: key in git history or logs, key file
with loose permissions on a shared host, a departed employee/vendor who
had access, a host or secret-store breach, signatures you did not make.

1. **Revoke first, investigate second.** Every hour the key stays
   `active` is an hour forged quotes/receipts verify as live documents.
   Run the revocation drill with `revocation_reason: "compromise"` and
   `revoked_at` set to the earliest plausible exposure time.
2. Stand up the replacement key from clean custody — new secret-store
   entry / KMS key / host credentials, not the same ones that leaked.
3. Assume everything signed after the exposure time is suspect, including
   by you: re-issue or re-confirm affected quotes/receipts out of band
   where money moved.
4. Check adjacent secrets (payment tokens, admin tokens, database
   credentials) that shared the custody path; rotate them too.
5. Disclose to affected counterparties and registries. A prompt,
   specific disclosure preserves trust; a forged receipt discovered by
   someone else destroys it.

`loss` (key unavailable, no evidence of exposure) follows the same
drill with `revocation_reason: "loss"`; `superseded` and `cessation`
are for orderly replacement and shutdown, where `retired` is usually
the better status unless you need verifiers to distrust post-`revoked_at`
signatures.

## Gateway / delegate custody

A hosted gateway signs on behalf of many businesses, so its custody
failure is every tenant's failure:

- **One keypair per tenant**, never a shared gateway key signing for all
  brands. Delegation is declared inside each business-signed discovery
  document (`spec/TRUST-AND-IDENTITY.md` §1.4) with scope and validity
  window; the gateway holds the delegate private keys, the business
  keeps its own identity key and can revoke the delegation by
  republishing discovery without it.
- Store tenant keys in a KMS with per-tenant keys and IAM, or in an
  encrypted key store (the reference gateway's `GATEWAY_KEY_FILE` is the
  development-grade version: 0600, outside the repo, backed up
  encrypted). Encrypt at rest with a master key held separately from
  the store; a plaintext JSON file of every tenant's private key on a
  shared disk is a breach waiting for a date.
- Isolate tenants in code and in custody: a request for tenant A must
  never be able to select tenant B's key, and key-store access should
  be logged per tenant.
- On offboarding, delete the tenant's private key and confirm deletion;
  the business republishes discovery without the delegation. Keep the
  tenant's *public* key history available for the dispute window.
- The gateway's own platform key (signing its own discovery/registry
  interactions) is separate from tenant delegate keys and follows the
  same rules as a business key.

## Backup and recovery

- A lost key with no backup means revocation (`loss`), a trust downgrade,
  and unverifiable new documents until agents re-pin — survivable, but
  avoidable. Keep an encrypted backup (or KMS multi-region replication)
  with access limited to named operators, and test restoring it.
- A backup you cannot account for is a compromise. Inventory every copy:
  secret store, key file, backup, KMS export (there should be none),
  operator laptops (there should be none).
- Prefer a published `pending` standby key over a backed-up copy of the
  active key: activation of a standby is a clean rotation, while
  restoring a copy reintroduces every exposure the copy ever had.

## Checklist

- [ ] Private key generated outside the repo; only the public half published
- [ ] Custody is KMS/HSM, secret-manager env, or a 0600 key file in a 0700 directory
- [ ] No key material in git history, logs, images, or tickets; secret scanning on
- [ ] Dated, unique `key_id`; no duplicate `key_id` entries in discovery
- [ ] Rotation scheduled; successor published `pending` ≥ 7 days before activation
- [ ] Retired/revoked public keys retained ≥ dispute window (≥ 400 days recommended)
- [ ] Revocation drill rehearsed; standby key or clean-custody replacement ready
- [ ] Backups encrypted, inventoried, restore-tested
- [ ] Gateway: per-tenant keys, delegation declared in business-signed discovery, offboarding deletion
