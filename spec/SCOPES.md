# Default Scope Vocabulary

Status: Draft 0.1 normative. Companion: [CORE.md](CORE.md) §5,
[APPROVAL-UX.md](APPROVAL-UX.md), [TRUST-AND-IDENTITY.md](TRUST-AND-IDENTITY.md).

Scopes name *what a grant lets an agent do*, in words a user can
approve and a business can enforce. Capabilities declare the scopes
they need (`scopes` in capability.schema.json); discovery lists
`scopes_supported`; approvals/mandates consent to scopes. A scope is
never a substitute for hash-bound approval of a specific deal — it
bounds standing permission, the quote/approval pair authorizes the
transaction.

## 1. Shape

Each scope declaration carries hints so approval surfaces can render
risk without understanding the vertical:

```json
{"id": "bookings.create", "change": "write",
 "reversibility": "reversible_with_fee", "personal_data": "pseudonymous"}
```

- `change`: `read` | `write` | `destructive`
- `reversibility`: `fully_reversible` | `reversible_with_fee` |
  `time_limited` | `irreversible`
- `personal_data`: `none` | `pseudonymous` | `contact` | `identity` |
  `sensitive` (health, financial credentials, precise location, …)

Hints are claims: a business declaring `read`/`none` and then
mutating state or collecting identity is non-conformant, and the
receipt/evidence bundle is how that gets proven.

## 2. Default vocabulary

| Scope | Change | Reversibility | Personal data | Meaning |
|---|---|---|---|---|
| `bookings.read` | read | fully_reversible | pseudonymous | View own bookings/appointments |
| `bookings.create` | write | reversible_with_fee | pseudonymous | Create a booking (quote+approval still required) |
| `bookings.modify` | write | time_limited | pseudonymous | Reschedule/change a booking |
| `bookings.cancel` | destructive | time_limited | pseudonymous | Cancel a booking, fees per quote terms |
| `orders.read` | read | fully_reversible | pseudonymous | View own orders/receipts/status |
| `orders.create` | write | reversible_with_fee | contact | Place an order (shipping contact released post-approval) |
| `orders.modify` | write | time_limited | contact | Change an unfulfilled order |
| `orders.cancel` | destructive | time_limited | pseudonymous | Cancel/return an order |
| `account.read` | read | fully_reversible | identity | View linked account profile |
| `account.update` | write | fully_reversible | identity | Update profile/preferences |
| `account.delete` | destructive | irreversible | identity | Delete account/data — strong approval, never mandate-only |
| `messages.read` | read | fully_reversible | pseudonymous | Read support/conversation threads |
| `messages.send` | write | irreversible | pseudonymous | Send a message as the user (disclosed as agent-sent, see §4) |
| `payments.authorize` | write | time_limited | sensitive | Authorize payment up to a cap bound to a commitment hash |
| `payments.refund` | write | fully_reversible | pseudonymous | Request/track refunds to original instrument |
| `events.read` | read | fully_reversible | pseudonymous | Replay own lifecycle-event history (EVENTS-AND-LIFECYCLE.md §8) |
| `receipts.read` | read | fully_reversible | pseudonymous | Read own receipts and order/booking status |

Profiles may add scopes namespaced by profile (`beauty.shade_profile.read`)
with the same hint shape; they must not redefine defaults. Unknown
scope ids are must-ignore for display, but a capability requiring an
unknown scope must not be invoked (MUST-IGNORE-AND-VERSIONING.md §2).

## 3. Grant rules

- Least privilege: agents request the narrowest scopes for the task;
  businesses must not bundle unrelated scopes as a condition of a
  capability (no `account.delete` to book a haircut).
- `destructive` or `irreversible` scopes always require explicit
  per-action user approval; standing mandates may cover at most
  `write` + `fully_reversible`/`reversible_with_fee` within caps
  (APPROVAL-UX.md mandates).
- `sensitive` personal data requires strong approval and field-level
  consent in the approval `scope.data_fields_consented`.
- Grants expire, are revocable, and revocation cascades to bound
  subscriptions, pending approvals, and uncaptured payment
  authorizations (GRANTS-AND-REVOCATION.md). Scope use is auditable
  against receipts and the grant audit log.

## 4. Disclosure tie-in

`messages.send` and any conversation action carry participant
disclosure (support-message.schema.json): the business and the user
can always tell whether a human or an AI agent is speaking, and a
handoff to a human is a first-class, disclosed event — never a
silent substitution. See CORE.md §8.
