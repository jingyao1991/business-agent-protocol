"""Personal-agent client for the Merchant Agent Protocol.

Runs the lifecycle discover -> capabilities -> quote -> approve ->
execute -> receipt (plus status/cancel follow-up), verifying every
business signature and the quote ``commitment_hash`` before trusting
an object (spec/CANONICALIZATION.md section 4). Stdlib only
(``urllib`` for HTTP).

Approval safety: :meth:`MerchantAgentProtocolClient.approve` requires the caller to pass
the exact ``commitment_hash`` explicitly and refuses to sign anything
that does not match the verified quote. The SDK cannot prove the user
consented -- your approval surface must show the signed quote's terms
and obtain explicit confirmation before calling ``approve`` (see
spec/APPROVAL-UX.md). Never auto-approve.
"""

from __future__ import annotations

import copy
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional

from .canonical import DuplicateKeyError, capability_hash, commitment_hash, hashes_equal, parse_json_strict, sha256_hash, sign_document, verify_document, verify_with_signing_key
from .ed25519 import Ed25519KeyPair

__all__ = [
    "MerchantAgentProtocolClient",
    "MerchantAgentProtocolError",
    "MerchantAgentProtocolVerificationError",
    "MerchantAgentProtocolVersionError",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "PROTOCOL_VERSION_HEADER",
    "negotiate_protocol_version",
    "is_key_usable_for_document",
    "key_policy_violation",
    "money_equal",
    "payment_purpose_for_quote",
    "quote_terms_violation",
    "format_money",
    "approval_preview",
    "sanitize_approval_text",
    "simulated_payment_authorization",
    "build_subscription_request",
    "build_grant_request",
]

#: Document classes for the signing-key status policy. "discovery" and
#: "quote" are live documents; "receipt" and "lifecycle" are archival
#: documents that may legitimately outlive the key that signed them.
LIVE_DOCUMENT_KINDS = ("discovery", "quote")
ARCHIVAL_DOCUMENT_KINDS = ("receipt", "lifecycle")


class MerchantAgentProtocolError(Exception):
    """A Merchant Agent Protocol error object returned by the business (schemas/error.schema.json)."""

    def __init__(self, status: int, body: Any):
        self.status = status
        self.body = body
        # Never let a malformed/spoofed error object steer retry or
        # consent behaviour (ERROR-REGISTRY section 3, cycle 22):
        # code/category trusted only as a consistent taxonomy pair,
        # http_status must match transport, retryable honoured only
        # for transient/capacity/policy.
        self.code = "merchant-agent-protocol.transient.unknown"
        self.category = "transient"
        self.retryable = False
        if isinstance(body, Mapping):
            raw_code = body.get("code")
            match = re.match(
                r"^merchant-agent-protocol\.(validation|consent|payment|capacity|policy|transient|business_fault|agent_fault|dispute)\.[a-z_]+$",
                raw_code) if isinstance(raw_code, str) else None
            consistent = bool(match and body.get("category") == match.group(1)
                              and body.get("http_status", status) == status)
            if consistent:
                self.code = raw_code
                self.category = match.group(1)
                self.retryable = bool(body.get("retryable") is True and
                                      self.category in ("transient", "capacity", "policy"))
            message = body.get("message")
            if not isinstance(message, str) or not message:
                message = f"Merchant Agent Protocol request failed with HTTP {status}"
            message = message[:2000]
        else:
            message = str(body)[:2000]
        super().__init__(f"HTTP {status} {self.code}: {message}".strip())


class MerchantAgentProtocolVerificationError(Exception):
    """A received object failed signature or commitment_hash verification."""


#: Protocol versions this SDK speaks, highest first. Draft 0.1 only.
SUPPORTED_PROTOCOL_VERSIONS = ("0.1",)

#: Version-negotiation header (spec/TRANSPORT-BINDING.md section 3).
PROTOCOL_VERSION_HEADER = "Merchant-Agent-Protocol-Protocol-Version"

_VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+$")


class MerchantAgentProtocolVersionError(MerchantAgentProtocolVerificationError):
    """Version negotiation failed (cycle 21).

    The business's signed discovery ``protocol_versions`` and this
    client's supported versions have no mutual entry, the discovery
    version declaration is malformed, or the business answered in a
    different version than the one negotiated. The client refuses
    rather than silently downgrading or guessing semantics
    (spec/MUST-IGNORE-AND-VERSIONING.md section 4,
    spec/TRANSPORT-BINDING.md section 3). ``code`` is the wire
    taxonomy code a business would send for the same refusal.
    """

    code = "merchant-agent-protocol.validation.unsupported_version"

    def __init__(self, message, business_versions=(), supported_versions=()):
        super().__init__(message)
        self.business_versions = list(business_versions)
        self.supported_versions = list(supported_versions)


def _validate_version_list(versions, label, supported):
    if (
        not isinstance(versions, (list, tuple))
        or len(versions) == 0
        or any(not isinstance(v, str) or not _VERSION_PATTERN.match(v) for v in versions)
    ):
        raise MerchantAgentProtocolVersionError(
            f"{label} must be a non-empty list of 'major.minor' protocol "
            f"versions, got {versions!r}; refusing to guess which semantics "
            "the business speaks "
            "(merchant-agent-protocol.validation.unsupported_version)",
            [str(v) for v in versions] if isinstance(versions, (list, tuple)) else [],
            list(supported),
        )
    if len(set(versions)) != len(versions):
        raise MerchantAgentProtocolVersionError(
            f"{label} lists a protocol version more than once "
            f"({', '.join(versions)}); the declaration is malformed and "
            "negotiation refuses rather than guessing",
            list(versions),
            list(supported),
        )
    return list(versions)


def negotiate_protocol_version(business, supported=SUPPORTED_PROTOCOL_VERSIONS):
    """Select the highest mutually supported protocol version.

    ``business`` is the signed discovery document (its
    ``protocol_versions`` list is read, and
    ``merchant_agent_protocol_version``, when present, must be a member
    of it) or a bare version list. ``supported`` defaults to
    :data:`SUPPORTED_PROTOCOL_VERSIONS`. There is no silent downgrade:
    no mutual version, or a malformed declaration, raises
    :class:`MerchantAgentProtocolVersionError` naming both lists -- the
    caller offers the business's human fallback or upgrades, it never
    transacts under guessed semantics
    (spec/MUST-IGNORE-AND-VERSIONING.md section 4, cycle 21).
    """
    supported_list = _validate_version_list(
        supported, "supported protocol versions", supported)
    is_doc = isinstance(business, Mapping)
    business_list = _validate_version_list(
        business.get("protocol_versions") if is_doc else business,
        "discovery protocol_versions",
        supported_list,
    )
    preferred = business.get("merchant_agent_protocol_version") if is_doc else None
    if preferred is not None and preferred not in business_list:
        raise MerchantAgentProtocolVersionError(
            f"discovery merchant_agent_protocol_version {preferred!r} is not "
            f"a member of protocol_versions [{', '.join(business_list)}]; "
            "the signed declaration is inconsistent, refusing to negotiate",
            business_list,
            supported_list,
        )
    mutual = [v for v in business_list if v in supported_list]
    if not mutual:
        raise MerchantAgentProtocolVersionError(
            "no mutually supported Merchant Agent Protocol version: the "
            f"business speaks [{', '.join(business_list)}], this client "
            f"supports [{', '.join(supported_list)}] "
            "(merchant-agent-protocol.validation.unsupported_version); "
            "refusing rather than silently downgrading -- use the "
            "business's human fallback or upgrade the client",
            business_list,
            supported_list,
        )
    return max(mutual, key=lambda v: tuple(int(part) for part in v.split(".")))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 date-time; None when missing/unparseable.

    Naive timestamps are treated as UTC (Merchant Agent Protocol timestamps are UTC).
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def key_policy_violation(
    key: Mapping[str, Any], signed_at: Any, kind: str
) -> Optional[str]:
    """Signing-key status policy (docs/KEY-CUSTODY.md, discovery schema).

    - ``pending``: never verifies anything (published ahead of
      activation so agents can cache it; must not sign yet).
    - ``active``: verifies live and archival documents.
    - ``retiring`` / ``retired``: archival only (``receipt`` /
      ``lifecycle``), and only when signed at or before ``valid_until``
      when one is published. A retiring/retired key signing a fresh
      discovery or quote is a rotation bug or an attacker with an old
      key -- reject either way.
    - ``revoked``: archival only, and only when signed strictly before
      ``revoked_at``. A revoked key with no (or an unparseable)
      ``revoked_at`` verifies nothing: without the timestamp there is
      no way to show the signature predates the revocation.
    - unknown status: verifies nothing (fail closed).

    ``key`` is a discovery ``signing_keys`` entry, ``signed_at`` the
    document's SIGNED body timestamp (never the unauthenticated
    ``signature.signed_at``; KNOWN-ISSUES #5, cycle 19), ``kind`` one
    of ``discovery``,
    ``quote``, ``receipt``, ``lifecycle``. Returns a human-readable
    violation reason, or None when the key is usable.
    """
    key_id = key.get("key_id")
    status = key.get("status")
    live = kind in LIVE_DOCUMENT_KINDS
    if kind == "discovery" and key.get("use") is not None and key.get("use") != "discovery":
        return (f"signing key {key_id} has use {key.get('use')!r} "
                "and must not sign discovery")
    if key.get("valid_from") is not None:
        valid_from = _parse_iso(key.get("valid_from"))
        signed0 = _parse_iso(signed_at)
        if valid_from is None or signed0 is None or signed0 < valid_from:
            return f"signing key {key_id} was not yet valid at the {kind} body timestamp"
    if status == "active":
        if key.get("valid_until") is not None:
            valid_until = _parse_iso(key.get("valid_until"))
            signed = _parse_iso(signed_at)
            if valid_until is None or signed is None or signed > valid_until:
                return (f"signing key {key_id} is active but the {kind} "
                        "was signed after its valid_until")
        return None
    if status == "pending":
        return f"signing key {key_id} is pending (published but not yet active)"
    if status in ("retiring", "retired"):
        if live:
            return (
                f"signing key {key_id} is {status} and must not sign "
                f"live {kind} documents"
            )
        if key.get("valid_until") is not None:
            valid_until = _parse_iso(key.get("valid_until"))
            if valid_until is None:
                return f"signing key {key_id} has an unparseable valid_until"
            signed = _parse_iso(signed_at)
            if signed is None or signed > valid_until:
                return (
                    f"signing key {key_id} is {status} and the {kind} "
                    "was signed after its valid_until"
                )
        return None
    if status == "revoked":
        if live:
            return (
                f"signing key {key_id} is revoked and must not sign "
                f"live {kind} documents"
            )
        if not key.get("revoked_at"):
            return (
                f"signing key {key_id} is revoked with no revoked_at; "
                f"cannot show the {kind} predates revocation"
            )
        revoked_at = _parse_iso(key.get("revoked_at"))
        if revoked_at is None:
            return f"signing key {key_id} has an unparseable revoked_at"
        signed = _parse_iso(signed_at)
        if signed is None or signed >= revoked_at:
            return (
                f"signing key {key_id} was revoked at "
                f"{key.get('revoked_at')}, at or before the {kind} was signed"
            )
        return None
    return f"signing key {key_id} has unknown status {status!r}"


def is_key_usable_for_document(
    key: Mapping[str, Any], signed_at: Any, kind: str
) -> bool:
    """Boolean form of :func:`key_policy_violation`."""
    return key_policy_violation(key, signed_at, kind) is None


_PAN_SHAPED_RE = re.compile(r"^[0-9][0-9 -]{11,}[0-9]$")


def money_equal(a: Any, b: Any) -> bool:
    """Exact money equality: closed money, same minor units/currency."""
    return (
        _is_money(a) and _is_money(b)
        and set(a) == {"amount_minor", "currency"}
        and set(b) == {"amount_minor", "currency"}
        and a.get("amount_minor") == b.get("amount_minor")
        and a.get("currency") == b.get("currency")
    )


def _is_money(value: Any) -> bool:
    return (
        isinstance(value, Mapping)
        and isinstance(value.get("amount_minor"), int)
        and not isinstance(value.get("amount_minor"), bool)
        and 0 <= value["amount_minor"] <= 2**53 - 1
        and isinstance(value.get("currency"), str)
        and len(value["currency"]) == 3
        and value["currency"].isalpha()
        and value["currency"].isupper()
    )


def payment_purpose_for_quote(quote: Mapping[str, Any]) -> str:
    """Payment purpose for a quote: ``"deposit"`` for a deposit plan
    (``parameters.payment_plan == "deposit"`` or
    ``payment.timing == "deposit_then_balance"``), else
    ``"full_payment"``."""
    parameters = quote.get("parameters") if isinstance(quote, Mapping) else None
    payment = quote.get("payment") if isinstance(quote, Mapping) else None
    plan = parameters.get("payment_plan") if isinstance(parameters, Mapping) else None
    timing = payment.get("timing") if isinstance(payment, Mapping) else None
    return "deposit" if plan == "deposit" or timing == "deposit_then_balance" else "full_payment"


# Fields the SDK understands on the quote / payment / money objects.
# Anything else is an unknown critical field: the business may be
# committing the user to terms this SDK cannot see (must-ignore does
# not extend to the money/consent core), so verification fails closed.
# ``extensions`` remains the sanctioned place for extra data.
_QUOTE_FIELDS = {
    "quote_id", "capability_id", "business", "status", "issued_at",
    "expires_at", "parameters", "price", "line_items", "taxes_included",
    "commitment_hash", "terms", "hold", "data_required", "payment",
    "approval_requirement", "signature", "extensions", "protocol_version",
    "capability_version", "capability_hash",
}
_PAYMENT_FIELDS = {"required", "methods", "amount_cap", "timing",
                   "amount_due_on_execute", "balance_due_on_fulfillment"}
_MONEY_FIELDS = {"amount_minor", "currency"}


def quote_terms_violation(quote: Any) -> Optional[str]:
    """Cycle-2 quote-terms policy, checked on every quote before it is
    presented or approved. Returns a violation reason, or None.

    - Unknown critical fields on the quote, payment, or price/cap
      money objects are refused (fail closed).
    - ``approval_requirement == "none"`` combined with a positive
      price, a positive cap, or ``payment.required`` is a silent
      commitment -- the business claims no approval is needed while
      money would move -- and is refused. (``"none"`` is only for
      genuinely free/no-payment quotes.)
    - The canonical cap ``quote.payment.amount_cap`` must be present,
      in the price currency, and at least the price.
    """
    if not isinstance(quote, Mapping):
        return "quote is not an object"
    unknown = sorted(set(quote) - _QUOTE_FIELDS)
    if unknown:
        return f"quote carries unknown critical field(s): {', '.join(unknown)}"
    payment = quote.get("payment")
    if not isinstance(payment, Mapping):
        return "quote.payment is missing"
    unknown = sorted(set(payment) - _PAYMENT_FIELDS)
    if unknown:
        return f"quote.payment carries unknown critical field(s): {', '.join(unknown)}"
    for label, money in (("price", quote.get("price")),
                         ("payment.amount_cap", payment.get("amount_cap"))):
        if isinstance(money, Mapping):
            unknown = sorted(set(money) - _MONEY_FIELDS)
            if unknown:
                return f"quote.{label} carries unknown critical field(s): {', '.join(unknown)}"
        if not _is_money(money):
            return f"quote.{label} is not valid money (integer minor units + ISO currency)"
    price, cap = quote["price"], payment["amount_cap"]
    if cap["currency"] != price["currency"]:
        return (
            f"quote payment amount_cap currency {cap['currency']} does not "
            f"match price currency {price['currency']}"
        )
    if cap["amount_minor"] < price["amount_minor"]:
        return (
            f"quote payment amount_cap {cap['amount_minor']} is below the "
            f"price {price['amount_minor']} {price['currency']}"
        )
    due_total = 0
    for field in ("amount_due_on_execute", "balance_due_on_fulfillment"):
        leg = payment.get(field)
        if leg is None:
            continue
        if not _is_money(leg) or set(leg) - _MONEY_FIELDS:
            return f"quote.payment.{field} is not valid closed money"
        if leg["currency"] != cap["currency"]:
            return f"quote.payment.{field} currency does not match the cap currency"
        due_total += leg["amount_minor"]
    if due_total > cap["amount_minor"]:
        return "quote payment charge split exceeds the amount_cap"
    # Closed consent-bearing sub-objects + structural terms (cycle 22).
    def closed(obj, known, label):
        if not isinstance(obj, Mapping):
            return f"quote.{label} is missing or not an object"
        unknown = sorted(set(obj) - set(known))
        if unknown:
            return f"quote.{label} carries unknown critical field(s): {', '.join(unknown)}"
        return None

    issue = (
        closed(quote.get("business"), ("domain", "legal_name"), "business")
        or closed(quote.get("terms"),
                  ("summary", "cancellation_policy", "cancellation_deadline",
                   "refund_policy", "terms_url"), "terms")
        or (closed(quote.get("hold"), ("hold_id", "expires_at"), "hold")
            if quote.get("hold") is not None else None))
    if issue:
        return issue
    domain = (quote.get("business") or {}).get("domain")
    if not isinstance(domain, str) or not re.match(
            r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", domain):
        return "quote.business.domain is not a valid business domain"
    terms = quote.get("terms") or {}
    if not terms.get("summary") or not terms.get("cancellation_policy"):
        return "quote.terms.summary and cancellation_policy are required"
    if terms.get("terms_url") is not None and not (
            isinstance(terms["terms_url"], str)
            and terms["terms_url"].startswith("https://")):
        return "quote.terms.terms_url must be an https URL"
    if quote.get("status") != "quoted":
        return f"quote status {quote.get('status')!r} is not 'quoted'; refusing to present or approve it"
    line_items = quote.get("line_items")
    if not isinstance(line_items, list) or not line_items:
        return "quote.line_items must be a non-empty array"
    line_total = 0
    for item in line_items:
        issue = closed(item, ("description", "quantity", "unit_amount", "amount"),
                       "line_items[]")
        if issue:
            return issue
        amount = item.get("amount")
        unit = item.get("unit_amount")
        if (not item.get("description")
                or not isinstance(item.get("quantity"), int)
                or isinstance(item.get("quantity"), bool)
                or item["quantity"] < 1
                or not _is_money(amount) or set(amount) - _MONEY_FIELDS
                or (unit is not None and (not _is_money(unit) or set(unit) - _MONEY_FIELDS))):
            return "quote.line_items[] carries invalid description/quantity/money"
        if amount["currency"] != price["currency"] or (
                unit is not None and unit["currency"] != price["currency"]):
            return "quote.line_items[] currency does not match the price currency"
        line_total += amount["amount_minor"]
    if line_total != price["amount_minor"]:
        return (f"quote.line_items total {line_total} does not equal the "
                f"price {price['amount_minor']} {price['currency']}")
    data_required = quote.get("data_required")
    if not isinstance(data_required, list):
        return "quote.data_required must be an array"
    seen_fields = set()
    for entry in data_required:
        issue = closed(entry, ("field", "purpose", "required", "retention_days"),
                       "data_required[]")
        if issue:
            return issue
        retention = entry.get("retention_days")
        if (not isinstance(entry.get("field"), str)
                or not re.match(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$", entry["field"])
                or not entry.get("purpose")
                or not isinstance(entry.get("required"), bool)
                or (retention is not None and (
                    not isinstance(retention, int) or isinstance(retention, bool)
                    or retention < 0))):
            return "quote.data_required[] carries an invalid field/purpose/required/retention_days"
        if entry["field"] in seen_fields:
            return f"quote.data_required lists {entry['field']} more than once"
        seen_fields.add(entry["field"])
    methods = payment.get("methods")
    if (not isinstance(payment.get("required"), bool)
            or not isinstance(methods, list) or not methods
            or any(m not in ("card_wallet", "card", "bank", "invoice", "escrow", "none")
                   for m in methods)
            or len(set(methods)) != len(methods)
            or payment.get("timing") not in ("on_execute", "on_fulfillment", "deposit_then_balance")):
        return "quote.payment required/methods/timing are not recognized values"
    if payment["required"] and "none" in methods:
        return 'quote.payment.required is true but methods includes "none"'
    extensions = quote.get("extensions")
    if extensions is not None and (
            not isinstance(extensions, Mapping)
            or any(not re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", k) for k in extensions)):
        return "quote.extensions must be an object with namespaced keys"
    if quote.get("approval_requirement") not in ("none", "user_approval", "strong_approval"):
        return f"quote approval_requirement {quote.get('approval_requirement')!r} is not recognized"
    if quote["approval_requirement"] == "none" and (
        price["amount_minor"] > 0 or cap["amount_minor"] > 0
        or payment.get("required") is True
    ):
        return (
            'quote claims approval_requirement "none" but carries a '
            "price/cap or requires payment (silent commitment); refusing"
        )
    return None


_ZERO_DECIMAL_CURRENCIES = {
    "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF",
    "UGX", "VND", "VUV", "XAF", "XOF", "XPF",
}
_THREE_DECIMAL_CURRENCIES = {"BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"}


def format_money(money: Any) -> str:
    """Human-readable money from integer minor units: {4500,'USD'} ->
    'USD 45.00'. ISO 4217 exponents honoured exactly (cycle 22):
    zero-decimal currencies render the raw minor amount, three-decimal
    currencies (KWD/BHD/...) three fraction digits -- never a /100
    approximation that misstates an approval price."""
    if not _is_money(money) or set(money) != {"amount_minor", "currency"}:
        raw = money if isinstance(money, Mapping) else {}
        return f"{raw.get('amount_minor')} {raw.get('currency')} (invalid money)"
    currency, amount = money["currency"], money["amount_minor"]
    exponent = (0 if currency in _ZERO_DECIMAL_CURRENCIES
                else 3 if currency in _THREE_DECIMAL_CURRENCIES else 2)
    if exponent == 0:
        return f"{currency} {amount}"
    scale = 10 ** exponent
    return f"{currency} {amount // scale}.{amount % scale:0{exponent}d}"


def sanitize_approval_text(value: Any) -> str:
    """Render a business string on one approval-text line: control,
    bidi-override, and zero-width characters are escaped visibly so a
    terms summary cannot forge a second price line (cycle 22)."""
    def escape(match):
        return "\\u{%x}" % ord(match.group(0))
    return re.sub(
        "[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f"
        "\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]",
        escape, str(value if value is not None else ""))


def approval_preview(quote: Mapping[str, Any]) -> dict:
    """Everything an approval surface must render, from a verified quote:
    who (name + domain), what (parameters + line items), price,
    worst-case cap, charge split, terms, cancellation, expiry,
    approval requirement, data shared, and the exact commitment hash.
    Business strings are single-line sanitized in ``text``. Pure
    function; approves nothing. Mirrors the TypeScript SDK."""
    from .canonical import canonical_json
    business_doc = quote.get("business") or {}
    domain = sanitize_approval_text(business_doc.get("domain") or "unknown domain")
    legal_name = business_doc.get("legal_name")
    business = (f"{sanitize_approval_text(legal_name)} ({domain})"
                if legal_name else domain)
    data_required = [
        f"{sanitize_approval_text(d.get('field'))}"
        f"{' (required)' if d.get('required') else ' (optional)'}"
        + (f": {sanitize_approval_text(d.get('purpose'))}" if d.get("purpose") else "")
        for d in quote.get("data_required") or []]
    parameters = sanitize_approval_text(canonical_json(quote.get("parameters") or {}))
    line_items = [
        f"{sanitize_approval_text(i.get('description'))} x{i.get('quantity')}: "
        f"{format_money(i.get('amount'))}"
        for i in quote.get("line_items") or []]
    payment = quote["payment"]
    due = payment.get("amount_due_on_execute")
    balance = payment.get("balance_due_on_fulfillment")
    terms = quote["terms"]
    lines = [
        f"{business} \u2014 {sanitize_approval_text(quote.get('capability_id'))}",
        f"Parameters: {parameters}",
        *[f"Line item: {item}" for item in line_items],
        f"Price: {format_money(quote['price'])} "
        f"(max charge {format_money(payment['amount_cap'])})"
        + (f"; taxes {'included' if quote['taxes_included'] else 'not included'}"
           if "taxes_included" in quote else ""),
    ]
    if due is not None or balance is not None:
        lines.append(
            f"Due on execute: {format_money(due) if due else 'not stated'}; "
            f"balance on fulfillment: {format_money(balance) if balance else 'not stated'}")
    lines += [
        f"Payment: {'required' if payment.get('required') else 'not required'}; "
        f"timing {sanitize_approval_text(payment.get('timing'))}; methods "
        f"{', '.join(sanitize_approval_text(m) for m in payment.get('methods') or [])}",
        f"Terms: {sanitize_approval_text(terms['summary'])}",
        f"Cancellation: {sanitize_approval_text(terms['cancellation_policy'])}"
        + (f" (deadline {sanitize_approval_text(terms['cancellation_deadline'])})"
           if terms.get("cancellation_deadline") else ""),
    ]
    if terms.get("refund_policy"):
        lines.append(f"Refund: {sanitize_approval_text(terms['refund_policy'])}")
    if terms.get("terms_url"):
        lines.append(f"Terms URL: {sanitize_approval_text(terms['terms_url'])}")
    hold = quote.get("hold") or {}
    if hold.get("expires_at"):
        lines.append(f"Hold expires: {sanitize_approval_text(hold['expires_at'])}")
    lines += [
        f"Expires: {sanitize_approval_text(quote.get('expires_at'))}",
        f"Approval required: {sanitize_approval_text(quote.get('approval_requirement'))}",
        f"Data shared: {'; '.join(data_required) if data_required else 'none'}",
        f"Commitment hash: {sanitize_approval_text(quote['commitment_hash']['value'])}",
    ]
    preview = {
        "business": business,
        "business_domain": domain,
        "capability_id": quote.get("capability_id"),
        "price": format_money(quote["price"]),
        "max_charge": format_money(payment["amount_cap"]),
        "terms_summary": terms["summary"],
        "cancellation_policy": terms["cancellation_policy"],
        "expires_at": quote.get("expires_at"),
        "approval_requirement": quote.get("approval_requirement"),
        "data_required": data_required,
        "parameters": parameters,
        "line_items": line_items,
        "payment_timing": payment.get("timing"),
        "payment_methods": list(payment.get("methods") or []),
        "commitment_hash": quote["commitment_hash"],
        "text": "\n".join(lines),
    }
    if terms.get("cancellation_deadline"):
        preview["cancellation_deadline"] = terms["cancellation_deadline"]
    if terms.get("refund_policy"):
        preview["refund_policy"] = terms["refund_policy"]
    if terms.get("terms_url"):
        preview["terms_url"] = terms["terms_url"]
    if "taxes_included" in quote:
        preview["taxes_included"] = quote["taxes_included"]
    if hold.get("expires_at"):
        preview["hold_expires_at"] = hold["expires_at"]
    return preview


def simulated_payment_authorization() -> dict:
    """Simulated payment authorization for demos/tests ONLY (Draft 0.1
    has no live rails). Binding fields are filled/verified by approve()
    from the quote. Never use expecting real payment."""
    return {
        "authorization_id": f"auth_sim_{uuid.uuid4()}",
        "method": "card_wallet",
        "provider": "merchant-agent-protocol-simulated-wallet",
        "token_reference": "tok_test_simulated_only",
        "status": "authorized",
    }


def build_subscription_request(fields: Mapping[str, Any], keypair: Ed25519KeyPair,
                               key_id: str) -> dict:
    """Signed subscription-registration body (cycle 21).

    Freshness is the SIGNED body ``requested_at`` (required, +/-5 minutes
    at the business); ``signature.signed_at`` is unauthenticated advisory
    and must never be the freshness basis (KNOWN-ISSUES #5). Stamps a
    fresh nonce + ``requested_at`` inside the signed body and returns it
    for the caller to POST to the discovery events subscriptions route,
    retaining the one-time management token from the 201 response.
    """
    body = {"scopes": ["events.read"], **dict(fields)}
    body["nonce"] = f"subnonce-{uuid.uuid4()}"
    body["requested_at"] = _now_iso()
    body["protocol_version"] = "0.1"
    body["extensions"] = {
        "io.github.jingyao1991.merchant-agent-protocol.reference": {
            "agent_signing_key": keypair.signing_key(key_id)}}
    return sign_document(body, keypair, key_id)


def build_grant_request(fields: Mapping[str, Any], keypair: Ed25519KeyPair,
                        key_id: str) -> dict:
    """Signed grant-issuance body (cycle 21; see build_subscription_request).

    ``fields`` carries grantor/business/scopes/purpose/expires_at plus
    optional capability_ids/data_fields/spending_cap/consent_method. The
    consent terms_hash is computed over the normalized exact terms and
    ``requested_at``/``consented_at`` are stamped inside the signed body.
    """
    terms = {
        "business": fields["business"], "grantor": fields["grantor"],
        "scopes": fields["scopes"],
        "capability_ids": fields.get("capability_ids") or [],
        "data_fields": fields.get("data_fields") or [],
        "spending_cap": fields.get("spending_cap"),
        "purpose": fields["purpose"], "expires_at": fields["expires_at"],
    }
    now = _now_iso()
    body = {
        "business": terms["business"], "grantor": terms["grantor"],
        "scopes": terms["scopes"], "data_fields": terms["data_fields"],
        "spending_cap": terms["spending_cap"], "purpose": terms["purpose"],
        "expires_at": terms["expires_at"],
        "consent": {"method": fields.get("consent_method", "explicit_confirmation"),
                    "consented_at": now, "terms_hash": sha256_hash(terms)},
        "nonce": f"grantnonce-{uuid.uuid4()}", "requested_at": now,
        "protocol_version": "0.1",
        "extensions": {
            "io.github.jingyao1991.merchant-agent-protocol.reference": {
                "agent_signing_key": keypair.signing_key(key_id)}},
    }
    if terms["capability_ids"]:
        body["capability_ids"] = terms["capability_ids"]
    return sign_document(body, keypair, key_id)


def _is_loopback_host(hostname: Optional[str]) -> bool:
    """Loopback hostnames: localhost (+ subdomains), 127.0.0.0/8, ::1."""
    host = (hostname or "").lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost") or host == "::1":
        return True
    parts = host.split(".")
    return len(parts) == 4 and parts[0] == "127" and all(p.isdigit() for p in parts)


def _origin(parsed: urllib.parse.ParseResult) -> tuple:
    """(scheme, hostname, effective port) origin tuple for a parsed URL."""
    try:
        port = parsed.port
    except ValueError:
        raise MerchantAgentProtocolVerificationError(f"invalid port in URL: {parsed.geturl()}") from None
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return (parsed.scheme, (parsed.hostname or "").lower(), port)


def _validate_base_url(base_url: str) -> urllib.parse.ParseResult:
    """Validate the configured business base URL.

    http(s) only, no embedded credentials, no query/fragment, and https
    unless the host is loopback (local development). Raises
    MerchantAgentProtocolVerificationError -- a base the SDK cannot safely talk to is a
    trust failure, not a transport error.
    """
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise MerchantAgentProtocolVerificationError(f"base_url is not a valid http(s) URL: {base_url}")
    if parsed.username or parsed.password:
        raise MerchantAgentProtocolVerificationError(
            "base_url must not contain credentials; use headers instead"
        )
    if parsed.query or parsed.fragment:
        raise MerchantAgentProtocolVerificationError("base_url must not contain a query string or fragment")
    _origin(parsed)  # surface an invalid port now, not mid-lifecycle
    if not _is_loopback_host(parsed.hostname) and parsed.scheme != "https":
        raise MerchantAgentProtocolVerificationError(
            "base_url must use https for a non-loopback business "
            f"(got {parsed.scheme}://{parsed.netloc}); http is only "
            "accepted for loopback development bases"
        )
    return parsed


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse redirects instead of following them.

    urllib's default redirect handling copies request headers -- including
    Authorization -- onto the redirected request, so following a 3xx
    could send auth cross-origin. Merchant Agent Protocol endpoints are same-origin by
    containment; a redirect is a misconfiguration or an attack.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise MerchantAgentProtocolVerificationError(
            f"refusing redirect from {req.full_url} to {newurl}; "
            "auth is never sent cross-origin"
        )


class MerchantAgentProtocolClient:
    """Client for one business, identified by its base URL.

    ``base_url`` is the business origin, e.g. ``https://bistro.example``
    (discovery is fetched from ``/.well-known/merchant-agent-protocol.json``).
    Non-loopback bases must use https (http is accepted only for
    loopback development, e.g. ``http://127.0.0.1:8787``); discovery
    endpoints must be same-origin with the base, and auth headers are
    never sent cross-origin. A fresh ephemeral agent keypair is
    generated unless ``keypair`` is supplied; ``pseudonymous_id``
    defaults to a random pairwise ID -- never send raw user identity.
    """

    def __init__(
        self,
        base_url: str,
        *,
        keypair: Optional[Ed25519KeyPair] = None,
        agent_key_id: str = "python-sdk-agent-1",
        pseudonymous_id: Optional[str] = None,
        platform: str = "merchant-agent-protocol-python",
        timeout: float = 10.0,
        headers: Optional[Mapping[str, str]] = None,
        supported_protocol_versions=None,
    ):
        self._base = _validate_base_url(base_url)
        self.base_url = base_url.rstrip("/")
        self.keypair = keypair or Ed25519KeyPair.generate()
        self.agent_key_id = agent_key_id
        self.pseudonymous_id = pseudonymous_id or f"user_{uuid.uuid4().hex[:8]}"
        self.platform = platform
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) \
                or timeout <= 0 or timeout != timeout or timeout == float("inf"):
            raise MerchantAgentProtocolVerificationError(
                "timeout must be a positive finite number")
        self.timeout = timeout
        self._discovery_fetched_at: Optional[datetime] = None
        self.headers = dict(headers or {})
        #: Versions this client may negotiate, highest first. The
        #: negotiated version is the highest entry also present in the
        #: business's signed discovery ``protocol_versions``; with no
        #: mutual entry discover() raises
        #: MerchantAgentProtocolVersionError and no further request is
        #: made -- never a silent downgrade.
        self.supported_protocol_versions = _validate_version_list(
            supported_protocol_versions
            if supported_protocol_versions is not None
            else SUPPORTED_PROTOCOL_VERSIONS,
            "supported_protocol_versions option",
            SUPPORTED_PROTOCOL_VERSIONS,
        )
        #: Version negotiated from signed discovery, or None before
        #: discover(). Sent as the Merchant-Agent-Protocol-Protocol-Version
        #: header on every post-discovery request and as
        #: ``protocol_version`` in signed bodies.
        self.negotiated_protocol_version: Optional[str] = None
        self.discovery: Optional[dict] = None
        self._business_keys: dict[str, str] = {}
        # Full signing_keys entries by key_id: status/valid_until/
        # revoked_at drive the verification policy, not just the key.
        self._business_key_entries: dict[str, dict] = {}
        self._capabilities_url: Optional[str] = None
        self._actions_url: Optional[str] = None
        self._quote_hashes: dict[str, dict] = {}
        # Approver remembered from approve() so cancel()/dispute() can
        # sign the ownership proof for the same approver: by approval,
        # then by receipt once execute() maps it, plus most recent.
        self._approver_by_approval: dict[str, dict] = {}
        # Cycle 22: cap remembered from approve() so execute() can
        # refuse an over-cap receipt.
        self._approval_caps: dict[str, dict] = {}
        self._approver_by_receipt: dict[str, dict] = {}
        self._last_approver: Optional[dict] = None
        # Signed cancel/dispute bodies by (action, receipt, key),
        # resent byte-identically on idempotent replay.
        self._receipt_action_bodies: dict[tuple, dict] = {}

    # -- version negotiation -------------------------------------------------

    def _body_version(self) -> str:
        """Version stamped into signed bodies; discovery has run by then."""
        return self.negotiated_protocol_version or self.supported_protocol_versions[0]

    def _check_document_version(self, doc: Mapping[str, Any], label: str) -> None:
        """A signed instance must carry the negotiated version.

        Absent means 0.1, tolerated only when 0.1 is what was
        negotiated; anything else is a silent version switch and is
        refused.
        """
        negotiated = self.negotiated_protocol_version or "0.1"
        present = doc.get("protocol_version")
        if present is None:
            if negotiated != "0.1":
                raise MerchantAgentProtocolVersionError(
                    f"{label} carries no protocol_version (which means 0.1) "
                    f"but {negotiated} was negotiated; refusing a silent downgrade",
                    ["0.1"],
                    self.supported_protocol_versions,
                )
            return
        if present != negotiated:
            raise MerchantAgentProtocolVersionError(
                f"{label} protocol_version {present!r} does not match the "
                f"negotiated version {negotiated}; refusing rather than "
                "guessing its semantics "
                "(merchant-agent-protocol.validation.unsupported_version)",
                [str(present)],
                self.supported_protocol_versions,
            )

    # -- transport ---------------------------------------------------------

    def _request(self, method: str, url: str, body: Optional[Mapping[str, Any]] = None, extra_headers: Optional[Mapping[str,str]] = None) -> Any:
        # Defense in depth: requests (and therefore any Authorization
        # header) go to the configured base origin only, and redirects
        # are refused rather than followed to another origin.
        target = urllib.parse.urlparse(url)
        if _origin(target) != _origin(self._base):
            raise MerchantAgentProtocolVerificationError(
                f"refusing cross-origin Merchant Agent Protocol request to {target.scheme}://{target.netloc}; "
                f"only {self._base.scheme}://{self._base.netloc} is allowed and "
                "auth is never sent cross-origin"
            )
        # The negotiated version header is authoritative: a
        # caller-supplied header of the same name (any casing) must not
        # override it, or the wire version could silently differ from
        # the negotiated one. The discovery fetch itself carries no
        # version header -- negotiation reads the signed discovery
        # document first (TRANSPORT-BINDING section 3).
        caller_headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() != PROTOCOL_VERSION_HEADER.lower()
            and name.lower() != "content-type"
            and not name.lower().startswith("merchant-agent-protocol-read-")
        }
        caller_headers.update(extra_headers or {})
        request = urllib.request.Request(
            url,
            method=method,
            data=None if body is None else json.dumps(body).encode("utf-8"),
            headers={"content-type": "application/json", "accept": "application/json",
                     **caller_headers,
                     **({PROTOCOL_VERSION_HEADER: self.negotiated_protocol_version}
                        if self.negotiated_protocol_version else {})},
        )
        opener = urllib.request.build_opener(_RefuseRedirects())
        try:
            with opener.open(request, timeout=self.timeout) as response:
                # A present response version header that differs from
                # the negotiated version is a silent downgrade/switch:
                # refuse the document. An absent header is tolerated in
                # Draft 0.1 (servers MUST send it; TRANSPORT-BINDING
                # section 3) so pre-cycle-21 peers still work at the
                # negotiated 0.1.
                echoed = response.headers.get(PROTOCOL_VERSION_HEADER)
                if (self.negotiated_protocol_version and echoed is not None
                        and echoed != self.negotiated_protocol_version):
                    raise MerchantAgentProtocolVersionError(
                        f"business answered {method} {url} with "
                        f"{PROTOCOL_VERSION_HEADER}: {echoed}, but "
                        f"{self.negotiated_protocol_version} was negotiated; "
                        "refusing a silent version switch",
                        [echoed],
                        self.supported_protocol_versions,
                    )
                # Bounded body (1 MiB, as the validator) + strict:
                # duplicate keys reject before any signature/hash
                # check reads the document (KNOWN-ISSUES #9).
                raw = response.read(1024 * 1024 + 1)
                if len(raw) > 1024 * 1024:
                    raise MerchantAgentProtocolVerificationError(
                        f"business response from {url} exceeds 1048576 bytes; "
                        "refusing the document")
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    raise MerchantAgentProtocolVerificationError(
                        f"business response from {url} is not UTF-8 JSON") from None
                try:
                    parsed = parse_json_strict(text)
                except ValueError as err:
                    if isinstance(err, DuplicateKeyError):
                        raise
                    raise MerchantAgentProtocolError(
                        response.status,
                        {"message": f"non-JSON response from {url}: {text[:200]}"}) from None
                if not isinstance(parsed, dict):
                    raise MerchantAgentProtocolVerificationError(
                        f"business response from {url} is not a JSON object; "
                        "refusing the document")
                return parsed
        except DuplicateKeyError as err:
            raise MerchantAgentProtocolVerificationError(
                f"business response from {url} contains duplicate JSON "
                f"keys (merchant-agent-protocol.validation.duplicate_keys, key {err.key!r}); "
                "refusing the document"
            ) from None
        except urllib.error.HTTPError as err:
            raw = err.read(1024 * 1024 + 1)[:1024 * 1024].decode("utf-8", "replace")
            try:
                # An error body with duplicate keys is not a document
                # whose code/category can be trusted; it falls back
                # to the raw body, exactly like a non-JSON error.
                parsed = parse_json_strict(raw)
            except ValueError:
                parsed = raw
            raise MerchantAgentProtocolError(err.code, parsed) from None

    def _resolve_endpoint(self, endpoint_url: str) -> str:
        """Resolve a discovery endpoint with endpoint-origin containment.

        A (signed) discovery document must not redirect this client --
        or its auth headers -- to another origin:

        - Non-loopback base: the endpoint must be https and same-origin
          with the base (scheme + host + port). Cross-origin, subdomain,
          other-port, http-downgrade, credentialed, and non-http(s)
          endpoints raise MerchantAgentProtocolVerificationError. Relative endpoints
          resolve against the base and are same-origin.
        - Loopback dev exception: discovery documents carry canonical
          https endpoint URLs naming the public host even for a local
          business, so only the pathname+query is taken and the request
          is rewritten onto the configured base (same host/port/scheme).
          The named host is never contacted.
        """
        if not isinstance(endpoint_url, str) or not endpoint_url:
            raise MerchantAgentProtocolVerificationError("discovery endpoint is missing or not a string")
        absolute = urllib.parse.urljoin(self.base_url + "/", endpoint_url)
        target = urllib.parse.urlparse(absolute)
        if target.scheme not in ("http", "https") or not target.hostname:
            raise MerchantAgentProtocolVerificationError(
                f"refusing discovery endpoint with non-http(s) scheme: {endpoint_url}"
            )
        if target.username or target.password:
            raise MerchantAgentProtocolVerificationError(
                f"refusing credentialed discovery endpoint: {target.scheme}://{target.netloc}"
            )
        if _origin(target) == _origin(self._base):
            return urllib.parse.urlunparse(target._replace(fragment=""))
        if _is_loopback_host(self._base.hostname):
            return urllib.parse.urlunparse(
                (self._base.scheme, self._base.netloc, target.path, "", target.query, "")
            )
        if target.scheme != "https":
            raise MerchantAgentProtocolVerificationError(
                f"refusing non-https discovery endpoint for a non-loopback business: {endpoint_url}"
            )
        raise MerchantAgentProtocolVerificationError(
            f"refusing cross-origin discovery endpoint {target.scheme}://{target.netloc}: "
            f"endpoints must be same-origin with base_url ({self._base.scheme}://{self._base.netloc})"
        )

    # -- verification --------------------------------------------------------

    def _verify_business_doc(
        self, doc: Mapping[str, Any], what: str, kind: str
    ) -> None:
        """Verify a business-signed document under the key-status policy.

        ``kind`` is the policy class: live kinds (discovery, quote)
        require an active key; archival kinds (receipt, lifecycle)
        also accept retiring/retired/revoked keys within their
        valid_until/revoked_at bounds. See key_policy_violation.
        """
        sig = doc.get("signature") if isinstance(doc, Mapping) else None
        key_id = sig.get("key_id") if isinstance(sig, Mapping) else None
        entry = self._business_key_entries.get(key_id) if key_id else None
        if entry is None:
            raise MerchantAgentProtocolVerificationError(
                f"{what}: signature key_id {key_id!r} is not in the discovery signing_keys"
            )
        body_ts = next(
            (doc.get(f) for f in ("updated_at", "issued_at", "executed_at",
                                  "occurred_at", "approved_at")
             if isinstance(doc.get(f), str)), None)
        violation = key_policy_violation(entry, body_ts, kind)
        if violation is not None:
            raise MerchantAgentProtocolVerificationError(f"{what}: {violation}")
        if not verify_with_signing_key(doc, entry):
            raise MerchantAgentProtocolVerificationError(f"{what}: signature does not verify")

    # -- lifecycle -----------------------------------------------------------

    def discover(self) -> dict:
        """Fetch and verify the discovery document; returns it."""
        doc = self._request("GET", f"{self.base_url}/.well-known/merchant-agent-protocol.json")
        if not isinstance(doc, dict):
            raise MerchantAgentProtocolVerificationError("discovery document is not a JSON object")
        # Keep every published entry (Ed25519/ES256/RS256), whatever its status:
        # pending/retiring/retired/revoked entries still matter for
        # the verification policy (archival bounds, fail-closed
        # pending). Only the policy check decides usability, per
        # document kind. Duplicate key_ids are ambiguous -- reject.
        if not _is_loopback_host(self._base.hostname):
            raw_domain = (doc.get("business") or {}).get("domain") \
                if isinstance(doc.get("business"), Mapping) else None
            try:
                domain = raw_domain.encode("idna").decode("ascii").lower().rstrip(".") \
                    if isinstance(raw_domain, str) else ""
            except (UnicodeError, ValueError):
                domain = ""
            if not domain or domain != (self._base.hostname or "").lower().rstrip("."):
                raise MerchantAgentProtocolVerificationError(
                    f"discovery business.domain {raw_domain!r} does not match "
                    f"the serving host {self._base.hostname} "
                    "(merchant-agent-protocol.consent.domain_mismatch); "
                    "refusing to trust its keys or endpoints")
        entries: dict[str, dict] = {}
        seen_key_ids = set()
        signing_keys = doc.get("signing_keys")
        for entry in signing_keys if isinstance(signing_keys, list) else []:
            if not isinstance(entry, Mapping):
                continue
            key_id = entry.get("key_id")
            if isinstance(key_id, str) and key_id:
                if key_id in seen_key_ids:
                    raise MerchantAgentProtocolVerificationError(
                        f"discovery document publishes signing key {key_id!r} more than once"
                    )
                seen_key_ids.add(key_id)
            if entry.get("algorithm") not in ("Ed25519", "ES256", "RS256"):
                continue
            public_key = entry.get("public_key")
            if not key_id or not public_key:
                continue
            entries[key_id] = dict(entry)
        for key_id, entry in entries.items():
            prior = self._business_key_entries.get(key_id)
            if prior is not None and (
                    prior.get("public_key") != entry.get("public_key")
                    or prior.get("algorithm") != entry.get("algorithm")):
                raise MerchantAgentProtocolVerificationError(
                    f"signing key {key_id} changed its public key/algorithm "
                    "on re-discovery; refusing an unannounced key substitution")
        self._business_key_entries = entries
        self._business_keys = {k: v["public_key"] for k, v in entries.items()}
        if not any(e.get("status") == "active" for e in entries.values()):
            raise MerchantAgentProtocolVerificationError(
                "discovery document publishes no active signing_keys"
            )
        # Discovery is a live document: its signer must be active.
        self._verify_business_doc(doc, "discovery document", "discovery")
        # Version negotiation (cycle 21): read protocol_versions from
        # the signature-verified document and select the highest mutual
        # version before any further request. No mutual version raises
        # MerchantAgentProtocolVersionError here -- never a silent
        # downgrade, and a re-discovery that would change the
        # negotiated version mid-session is refused the same way
        # (start a new client).
        negotiated = negotiate_protocol_version(
            doc, self.supported_protocol_versions)
        if (self.negotiated_protocol_version is not None
                and negotiated != self.negotiated_protocol_version):
            raise MerchantAgentProtocolVersionError(
                f"discovery now negotiates protocol version {negotiated}, "
                f"but this client already negotiated "
                f"{self.negotiated_protocol_version} with this business; "
                "refusing a mid-session version switch -- create a new "
                "client to renegotiate",
                doc.get("protocol_versions") or [],
                self.supported_protocol_versions,
            )
        self.negotiated_protocol_version = negotiated
        endpoints = doc.get("endpoints") or {}
        if not endpoints.get("capabilities") or not endpoints.get("actions"):
            raise MerchantAgentProtocolVerificationError("discovery document lacks capabilities/actions endpoints")
        self._capabilities_url = self._resolve_endpoint(endpoints["capabilities"])
        self._actions_url = self._resolve_endpoint(endpoints["actions"]).rstrip("/")
        self.discovery = doc
        self._discovery_fetched_at = datetime.now(timezone.utc)
        return doc

    def _ensure_discovered(self) -> None:
        # Cached discovery trusted at most one hour (revocation
        # propagation bound); then re-fetch and re-verify.
        if self.discovery is None or self._discovery_fetched_at is None or \
                datetime.now(timezone.utc) - self._discovery_fetched_at > timedelta(hours=1):
            self.discover()

    def capabilities(self) -> list:
        """List the business's typed capabilities."""
        self._ensure_discovered()
        result = self._request("GET", self._capabilities_url)
        caps = result.get("capabilities") if isinstance(result, Mapping) else None
        if not isinstance(caps, list) or any(
                not isinstance(c, Mapping) or not isinstance(c.get("capability_id"), str)
                for c in caps):
            raise MerchantAgentProtocolVerificationError(
                "capabilities response does not carry a well-formed capabilities array")
        if len({c["capability_id"] for c in caps}) != len(caps):
            raise MerchantAgentProtocolVerificationError(
                "capabilities response lists a capability_id more than once")
        listed_all = (self.discovery or {}).get("capabilities") or []
        if len({c.get("capability_id") for c in listed_all
                if isinstance(c, Mapping)}) != len(listed_all):
            raise MerchantAgentProtocolVerificationError(
                "signed discovery lists a capability_id more than once")
        if listed_all:
            listed_ids = {c.get("capability_id") for c in listed_all
                          if isinstance(c, Mapping)}
            extra = next((c for c in caps if c["capability_id"] not in listed_ids), None)
            if extra is not None:
                raise MerchantAgentProtocolVerificationError(
                    f"capabilities endpoint serves {extra['capability_id']}, which "
                    "signed discovery does not list; refusing unsigned semantics")
        # Cycle 4: capabilities endpoint is unsigned; signed discovery binds
        # each capability's semantics hash. Refuse on any mismatch.
        for listed in (self.discovery or {}).get("capabilities") or []:
            served = next((c for c in caps if isinstance(c, Mapping)
                           and c.get("capability_id") == listed.get("capability_id")), None)
            if served is None:
                raise MerchantAgentProtocolVerificationError(
                    f"discovery lists capability {listed.get('capability_id')} "
                    "but the capabilities endpoint does not serve it")
            if (served.get("version") != listed.get("version")
                    or not hashes_equal(served.get("capability_hash"), listed.get("capability_hash"))
                    or not hashes_equal(capability_hash(served), listed.get("capability_hash"))):
                raise MerchantAgentProtocolVerificationError(
                    f"capability {listed.get('capability_id')} semantics hash does not "
                    "match signed discovery; refusing to transact")
        return caps

    def quote(self, capability_id: str, parameters: Mapping[str, Any]) -> dict:
        """Request a binding quote; verifies hash and signature.

        The request is signed (cycle-18 abuse tiers, TRUST-AND-IDENTITY
        section 6): proof of agent-key possession over {capability_id,
        parameters, nonce, requested_at, audience}. Businesses may give
        unsigned requests a smaller hold budget; the SDK always signs
        when verified discovery names the business domain (audience).
        """
        self._ensure_discovered()
        body: dict = {"capability_id": capability_id,
                      "parameters": dict(parameters),
                      "protocol_version": self._body_version()}
        audience = ((self.discovery or {}).get("business") or {}).get("domain")
        if audience:
            nonce = f"qr-{uuid.uuid4()}"
            requested_at = _now_iso()
            signed = sign_document(
                {"capability_id": capability_id, "parameters": dict(parameters),
                 "nonce": nonce, "requested_at": requested_at, "audience": audience},
                self.keypair, self.agent_key_id)
            body["agent_signing_key"] = self.keypair.signing_key(self.agent_key_id)
            body["quote_request"] = {"nonce": nonce, "requested_at": requested_at,
                                     "audience": audience,
                                     "signature": signed["signature"]}
        quote = self._request("POST", f"{self._actions_url}/quote", body)
        self._verify_quote(quote)
        if quote.get("capability_id") != capability_id:
            raise MerchantAgentProtocolVerificationError(
                f"quote capability_id {quote.get('capability_id')!r} does not "
                f"match the requested {capability_id}")
        return quote

    def _verify_quote(self, quote: Mapping[str, Any]) -> None:
        if not isinstance(quote, Mapping):
            raise MerchantAgentProtocolVerificationError("quote is not a JSON object")
        if not hashes_equal(quote.get("commitment_hash"), commitment_hash(quote)):
            raise MerchantAgentProtocolVerificationError(
                "quote commitment_hash does not recompute from the quote contents"
            )
        self._verify_business_doc(quote, "quote", "quote")
        issued = _parse_iso(quote.get("issued_at"))
        expires = _parse_iso(quote.get("expires_at"))
        if issued is None or expires is None or expires <= issued \
                or expires < datetime.now(timezone.utc):
            raise MerchantAgentProtocolVerificationError(
                f"quote {quote.get('quote_id')} has invalid or expired "
                f"issued_at/expires_at ({quote.get('issued_at')} / {quote.get('expires_at')})"
            )
        discovery_domain = ((self.discovery or {}).get("business") or {}).get("domain")
        quote_domain = (quote.get("business") or {}).get("domain") \
            if isinstance(quote.get("business"), Mapping) else None
        if quote_domain != discovery_domain:
            raise MerchantAgentProtocolVerificationError(
                f"quote business.domain {quote_domain!r} does not match signed "
                f"discovery {discovery_domain!r}; refusing a payee substitution")
        violation = quote_terms_violation(quote)
        if violation is not None:
            raise MerchantAgentProtocolVerificationError(violation)
        self._check_document_version(quote, "quote")
        listed_all = (self.discovery or {}).get("capabilities") or []
        listed = next((c for c in listed_all
                       if isinstance(c, Mapping)
                       and c.get("capability_id") == quote.get("capability_id")), None)
        if listed_all and listed is None:
            raise MerchantAgentProtocolVerificationError(
                f"quote capability {quote.get('capability_id')!r} is not in "
                "signed discovery; refusing unsigned capability semantics")
        if listed is not None and (
                not hashes_equal(quote.get("capability_hash"), listed.get("capability_hash"))
                or quote.get("capability_version") != listed.get("version")):
            raise MerchantAgentProtocolVerificationError(
                "quote capability_hash/version does not match signed discovery; "
                "capability semantics changed since discovery")
        if quote.get("quote_id"):
            self._quote_hashes[quote["quote_id"]] = quote["commitment_hash"]

    def approve(
        self,
        quote: Mapping[str, Any],
        *,
        commitment_hash: Mapping[str, Any],
        approver: Optional[Mapping[str, Any]] = None,
        scope: Optional[Mapping[str, Any]] = None,
        payment_authorization: Optional[Mapping[str, Any]] = None,
        approval_method: str = "explicit_confirmation",
        signer: Optional[Mapping[str, Any]] = None,
        mandate: Optional[Mapping[str, Any]] = None,
        purpose: Optional[str] = None,
        data_fields_consented: Optional[list] = None,
        expires_at: Optional[str] = None,
    ) -> dict:
        """Sign and record a user approval bound to ``commitment_hash``.

        ``commitment_hash`` is required and must be passed explicitly --
        it is the hash your approval surface showed the user. If it does
        not equal the verified quote's hash, nothing is signed or sent.

        The canonical cap is ``quote.payment.amount_cap``:
        ``scope.max_amount`` and the payment ``amount_cap`` must each
        exactly equal it; a supplied cap that differs raises
        :class:`MerchantAgentProtocolVerificationError`. ``payment_authorization``, when
        given, may omit the binding fields (``commitment_hash``,
        ``amount_cap``, ``quote_id``, ``business``, ``payer``,
        ``purpose``, ``valid_until`` -- filled from the verified
        quote/approver); if present they must match. Token references
        only -- never raw payment credentials.

        ``data_fields_consented`` defaults to exactly the quote's
        required ``data_required`` fields; that default is the user's
        consent to release them, so render them first (see
        ``approval_preview``) or pass the list explicitly.
        """
        self._ensure_discovered()
        self._verify_quote(quote)
        if not hashes_equal(commitment_hash, quote.get("commitment_hash")):
            raise MerchantAgentProtocolVerificationError(
                "explicit commitment_hash does not match the quote; refusing to approve"
            )
        if expires_at and expires_at != quote["expires_at"]:
            raise MerchantAgentProtocolVerificationError(
                "expires_at must equal the quote expires_at "
                "(payment valid_until is bound to it)"
            )
        cap = copy.deepcopy(quote["payment"]["amount_cap"])
        approver_doc = dict(approver) if approver else {
            "type": "user",
            "pseudonymous_id": self.pseudonymous_id,
            "platform": self.platform,
        }
        scope_doc = dict(scope) if scope else {}
        if set(scope_doc) - {"max_amount", "data_fields_consented", "purpose"}:
            raise MerchantAgentProtocolVerificationError(
                "scope carries unknown fields; refusing to sign unrendered consent terms")
        if (approver_doc.get("type") not in ("user", "delegate")
                or not approver_doc.get("pseudonymous_id")
                or not approver_doc.get("platform")):
            raise MerchantAgentProtocolVerificationError(
                "approver must be {type, pseudonymous_id, platform}")
        if approval_method not in ("explicit_confirmation", "biometric",
                                   "passkey", "delegated_mandate"):
            raise MerchantAgentProtocolVerificationError(
                f"approval_method {approval_method!r} is not recognized")
        if (approval_method == "delegated_mandate"
                or approver_doc.get("type") == "delegate") and mandate is None:
            raise MerchantAgentProtocolVerificationError(
                "delegate/delegated_mandate approval requires a mandate; "
                "refusing to sign an unbacked delegation")
        if quote.get("approval_requirement") == "strong_approval" and \
                approval_method not in ("biometric", "passkey"):
            raise MerchantAgentProtocolVerificationError(
                "quote requires strong_approval (biometric/passkey); "
                "refusing a silent downgrade")
        if signer is not None and signer.get("key_id") not in (None, self.agent_key_id):
            raise MerchantAgentProtocolVerificationError(
                "signer.key_id must be this client's agent key")
        if "max_amount" in scope_doc and not money_equal(scope_doc["max_amount"], cap):
            raise MerchantAgentProtocolVerificationError(
                "scope.max_amount must exactly equal the quote payment "
                f"amount_cap {cap['amount_minor']} {cap['currency']}"
            )
        scope_doc["max_amount"] = cap
        # Default consent is exactly the fields the quote declares
        # required (e.g. service.address for a cleaning visit). This is
        # consent, not a convenience default: the approval surface MUST
        # have rendered those fields (approval_preview lists them)
        # before approve() is called, and a business adding a required
        # field to a later quote widens this default without any code
        # change here -- pass data_fields_consented explicitly to pin
        # the set. An explicit empty list means "consent to nothing"
        # and must never be widened to the required set (cycle-14).
        required_fields = list(dict.fromkeys(
            d["field"] for d in (quote.get("data_required") or [])
            if isinstance(d, dict) and d.get("required") and d.get("field")
        ))
        if data_fields_consented is not None:
            default_consent = list(data_fields_consented)
        else:
            default_consent = required_fields or ["user.pseudonymous_id"]
        scope_doc.setdefault("data_fields_consented", default_consent)
        declared_fields = {d.get("field") for d in quote.get("data_required") or []
                           if isinstance(d, Mapping)}
        declared_fields.add("user.pseudonymous_id")
        consented = scope_doc["data_fields_consented"]
        if (not isinstance(consented, list)
                or any(not isinstance(f, str) or f not in declared_fields
                       for f in consented)
                or len(set(consented)) != len(consented)):
            raise MerchantAgentProtocolVerificationError(
                "data_fields_consented must list each consented field once "
                "and only fields the quote declares; refusing over-collection")
        if purpose and "purpose" not in scope_doc:
            scope_doc["purpose"] = purpose
        payment = None
        if payment_authorization is not None:
            payment = dict(payment_authorization)
            if (set(payment) - {"authorization_id", "method", "provider",
                                "token_reference", "status", "grant_id",
                                "amount_cap", "quote_id", "business", "payer",
                                "purpose", "valid_until", "commitment_hash",
                                "mandate_ref"}
                    or not payment.get("authorization_id")
                    or not isinstance(payment.get("token_reference"), str)
                    or not payment["token_reference"]
                    or re.fullmatch(r"[0-9 -]{13,25}", payment["token_reference"])
                    or payment.get("status", "authorized") != "authorized"
                    or payment.get("method") not in (quote["payment"].get("methods") or [])
                    or ("provider" in payment
                        and not isinstance(payment["provider"], str))):
                raise MerchantAgentProtocolVerificationError(
                    "payment authorization must be an authorized token "
                    "reference (never a raw credential) by a method the "
                    "quote offers, with no unknown fields")
            if "commitment_hash" in payment and not hashes_equal(
                payment["commitment_hash"], commitment_hash
            ):
                raise MerchantAgentProtocolVerificationError(
                    "payment_authorization is bound to a different commitment_hash"
                )
            binding = {
                "amount_cap": cap,
                "quote_id": quote["quote_id"],
                "business": copy.deepcopy(quote["business"]),
                "payer": {
                    "pseudonymous_id": approver_doc["pseudonymous_id"],
                    "platform": approver_doc["platform"],
                },
                "purpose": payment_purpose_for_quote(quote),
                "valid_until": quote["expires_at"],
            }
            for field, expected in binding.items():
                if field in payment and payment[field] != expected:
                    raise MerchantAgentProtocolVerificationError(
                        f"payment_authorization {field} does not match the "
                        "quote/approver binding; refusing to approve"
                    )
                payment[field] = expected
            payment["commitment_hash"] = dict(commitment_hash)
            # Cycle 22: never sign a voided/captured authorization, a
            # rail the quote never offered, a PAN-shaped token, or an
            # authorization with no id.
            token = payment.get("token_reference")
            if (
                payment.get("status", "authorized") != "authorized"
                or ("method" in payment
                    and payment["method"] not in (quote["payment"].get("methods") or []))
                or not isinstance(payment.get("authorization_id"), str)
                or not payment["authorization_id"]
                or not isinstance(token, str) or not token
                or _PAN_SHAPED_RE.match(token)
            ):
                raise MerchantAgentProtocolVerificationError(
                    "payment authorization must claim authorized status, use a "
                    "quote-offered method, carry an authorization_id, and use "
                    "an opaque token_reference (never a raw credential)"
                )
            payment.setdefault("status", "authorized")
        approval = sign_document(
            {
                "protocol_version": self._body_version(),
                "approval_id": str(uuid.uuid4()),
                "quote_id": quote["quote_id"],
                "capability_id": quote["capability_id"],
                "business": copy.deepcopy(quote["business"]),
                "commitment_hash": dict(commitment_hash),
                "approver": approver_doc,
                "approved_at": _now_iso(),
                "expires_at": expires_at or quote["expires_at"],
                "single_use": True,
                "nonce": f"nonce-{uuid.uuid4()}",
                "scope": scope_doc,
                "approval_method": approval_method,
                **({"signer": dict(signer)} if signer is not None else {}),
                **({"mandate": copy.deepcopy(dict(mandate))} if mandate is not None else {}),
                **({"payment_authorization": payment} if payment is not None else {}),
                "extensions": {
                    "io.github.jingyao1991.merchant-agent-protocol.reference": {
                        "agent_signing_key": self.keypair.signing_key(self.agent_key_id)
                    }
                },
            },
            self.keypair,
            self.agent_key_id,
        )
        recorded = self._request("POST", f"{self._actions_url}/approve", approval)
        if not isinstance(recorded, Mapping) or recorded.get("approval_id") != approval["approval_id"]:
            raise MerchantAgentProtocolVerificationError("recorded approval does not match the approval sent")
        if not hashes_equal(recorded.get("commitment_hash"), commitment_hash):
            raise MerchantAgentProtocolVerificationError("recorded approval is bound to a different commitment_hash")
        if not verify_document(recorded, self.keypair.public_key_b64url):
            raise MerchantAgentProtocolVerificationError("recorded approval signature does not verify")
        self._approver_by_approval[approval["approval_id"]] = approver_doc
        self._approval_caps[approval["approval_id"]] = copy.deepcopy(cap)
        self._last_approver = approver_doc
        return dict(recorded)

    def execute(
        self,
        quote_id: str,
        approval_id: str,
        *,
        idempotency_key: Optional[str] = None,
        expected_commitment_hash: Optional[Mapping[str, Any]] = None,
    ) -> dict:
        """Execute an approved quote idempotently; verifies the receipt."""
        self._ensure_discovered()
        key = idempotency_key or f"exec_{uuid.uuid4()}"
        # Cycle 21: sign the execute owner proof when the approver is
        # known (required under authenticated reads; ignored otherwise).
        receipt = self._request(
            "POST",
            f"{self._actions_url}/execute",
            {
                "quote_id": quote_id,
                "approval_id": approval_id,
                "idempotency_key": key,
            },
            extra_headers=self._execute_headers(quote_id, approval_id, key),
        )
        self._verify_receipt(receipt, expected_commitment_hash or self._quote_hashes.get(quote_id))
        if receipt.get("quote_id") != quote_id:
            raise MerchantAgentProtocolVerificationError(
                f"receipt quote_id {receipt.get('quote_id')!r} does not match "
                f"the executed quote {quote_id}")
        # Cycle 22: wrong quote/approval, non-completed status, or a
        # charge above the approved cap is not a successful execute.
        cap = self._approval_caps.get(approval_id)
        charged = receipt.get("amount_charged") if isinstance(receipt, Mapping) else None
        if (
            not isinstance(receipt, Mapping)
            or receipt.get("quote_id") != quote_id
            or receipt.get("approval_id") != approval_id
            or receipt.get("status") != "completed"
            or not _is_money(charged)
            or (cap is not None and (charged["currency"] != cap["currency"]
                                     or charged["amount_minor"] > cap["amount_minor"]))
        ):
            raise MerchantAgentProtocolVerificationError(
                "execute receipt does not match the approved quote/approval/cap "
                "or is not completed"
            )
        approver = self._approver_by_approval.get(approval_id)
        if approver is not None and isinstance(receipt, Mapping):
            self._approver_by_receipt[receipt["receipt_id"]] = approver
        return receipt

    def _verify_receipt(self, receipt: Any, expected_hash: Optional[Mapping[str, Any]]) -> None:
        if not isinstance(receipt, Mapping) or not receipt.get("receipt_id"):
            raise MerchantAgentProtocolVerificationError(
                "receipt is not a JSON object with a receipt_id")
        discovery_domain = ((self.discovery or {}).get("business") or {}).get("domain")
        receipt_domain = (receipt.get("business") or {}).get("domain") \
            if isinstance(receipt.get("business"), Mapping) else None
        if receipt_domain != discovery_domain:
            raise MerchantAgentProtocolVerificationError(
                f"receipt business.domain {receipt_domain!r} does not match "
                "signed discovery")
        charged = receipt.get("amount_charged")
        if charged is not None and (not _is_money(charged)
                                    or set(charged) - _MONEY_FIELDS):
            raise MerchantAgentProtocolVerificationError(
                "receipt amount_charged is not valid closed money")
        self._check_document_version(receipt, "receipt")
        self._verify_business_doc(receipt, "receipt", "receipt")
        if expected_hash is not None and not hashes_equal(
            receipt.get("commitment_hash"), expected_hash
        ):
            raise MerchantAgentProtocolVerificationError(
                "receipt commitment_hash does not match the approved quote"
            )

    def _execute_headers(self, quote_id: str, approval_id: str, idempotency_key: str) -> dict:
        approver = self._approver_by_approval.get(approval_id) or self._last_approver
        if not approver:
            return {}
        nonce = f"nonce-{uuid.uuid4()}"
        requested_at = _now_iso()
        signed = sign_document(
            {"action": "execute", "quote_id": quote_id, "approval_id": approval_id,
             "idempotency_key": idempotency_key,
             "requester": {"type": approver.get("type", "user"),
                           "pseudonymous_id": approver["pseudonymous_id"],
                           "platform": approver["platform"]},
             "nonce": nonce, "requested_at": requested_at},
            self.keypair, self.agent_key_id)
        return {
            "merchant-agent-protocol-read-requester": approver["pseudonymous_id"],
            "merchant-agent-protocol-read-platform": approver["platform"],
            "merchant-agent-protocol-read-nonce": nonce,
            "merchant-agent-protocol-read-requested-at": requested_at,
            "merchant-agent-protocol-read-key-id": self.agent_key_id,
            "merchant-agent-protocol-read-signature": signed["signature"]["value"],
        }

    def _read_headers(self, action: str, receipt_id: str) -> dict:
        approver = self._approver_by_receipt.get(receipt_id) or self._last_approver
        if not approver:
            return {}
        nonce = f"nonce-{uuid.uuid4()}"
        requested_at = _now_iso()
        signed = sign_document(
            {"action": action, "receipt_id": receipt_id,
             "requester": {"type": "user",
                           "pseudonymous_id": approver["pseudonymous_id"],
                           "platform": approver["platform"]},
             "nonce": nonce, "requested_at": requested_at},
            self.keypair, self.agent_key_id)
        return {
            "merchant-agent-protocol-read-requester": approver["pseudonymous_id"],
            "merchant-agent-protocol-read-platform": approver["platform"],
            "merchant-agent-protocol-read-nonce": nonce,
            "merchant-agent-protocol-read-requested-at": requested_at,
            "merchant-agent-protocol-read-key-id": self.agent_key_id,
            "merchant-agent-protocol-read-signature": signed["signature"]["value"],
        }

    def receipt(self, receipt_id: str) -> dict:
        """Fetch a signed receipt by ID and verify it."""
        self._ensure_discovered()
        receipt = self._request(
            "GET", f"{self._actions_url}/receipts/{urllib.parse.quote(receipt_id, safe='')}",
            extra_headers=self._read_headers("receipt.read", receipt_id))
        self._verify_receipt(receipt, None)
        if not isinstance(receipt, Mapping) or receipt.get("receipt_id") != receipt_id:
            raise MerchantAgentProtocolVerificationError(
                "receipt response does not match the requested receipt_id"
            )
        return receipt

    def status(self, receipt_id: str) -> dict:
        """Follow-up status; verifies every lifecycle event signature.

        Event signature is REQUIRED (EVENTS-AND-LIFECYCLE.md section 2):
        an unsigned event is rejected, never passed through unverified.
        """
        self._ensure_discovered()
        status = self._request(
            "GET", f"{self._actions_url}/status/{urllib.parse.quote(receipt_id, safe='')}",
            extra_headers=self._read_headers("status.read", receipt_id))
        if not isinstance(status, Mapping) or (
                status.get("receipt_id") is not None
                and status.get("receipt_id") != receipt_id) or (
                status.get("lifecycle_events") is not None
                and not isinstance(status.get("lifecycle_events"), list)):
            raise MerchantAgentProtocolVerificationError(
                "status response is malformed or for a different receipt")
        if isinstance(status, Mapping):
            for event in status.get("lifecycle_events") or []:
                if isinstance(event, Mapping):
                    subject = event.get("subject") or {}
                    if isinstance(subject, Mapping) and (
                            (subject.get("receipt_id") is not None
                             and subject.get("receipt_id") != receipt_id)
                            or ((subject.get("business") or {}).get("domain") is not None
                                and (subject.get("business") or {}).get("domain")
                                != ((self.discovery or {}).get("business") or {}).get("domain"))):
                        raise MerchantAgentProtocolVerificationError(
                            f"lifecycle event {event.get('event_type')} subject "
                            "does not match this receipt/business")
                    unsigned_event = {k: v for k, v in event.items()
                                      if k not in ("signature", "event_hash")}
                    if not hashes_equal(event.get("event_hash"),
                                        sha256_hash(unsigned_event)):
                        raise MerchantAgentProtocolVerificationError(
                            f"lifecycle event {event.get('event_type')} "
                            "event_hash does not recompute")
                if not isinstance(event, Mapping) or not event.get("signature"):
                    raise MerchantAgentProtocolVerificationError(
                        "lifecycle event "
                        f"{event.get('event_type') if isinstance(event, Mapping) else '?'}"
                        " is unsigned; event signature is required"
                    )
                self._check_document_version(
                    event, f"lifecycle event {event.get('event_type')}")
                self._verify_business_doc(
                    event,
                    f"lifecycle event {event.get('event_type')}",
                    "lifecycle",
                )
        return status

    def _receipt_action_body(
        self,
        action: str,
        receipt_id: str,
        idempotency_key: Optional[str],
        approver: Optional[Mapping[str, Any]],
        reason: Optional[str],
        description: Optional[str] = None,
    ) -> dict:
        """Signed cancel/dispute ownership body (cached for
        byte-identical idempotent replay). Approver resolution:
        explicit argument, then the approver stored for this
        receipt/approval, then the most recent from approve(); with
        none of those there is no ownership proof to sign, so this
        raises."""
        key = idempotency_key or f"{action}_{receipt_id}"
        cache_key = (action, receipt_id, key)
        cached = self._receipt_action_bodies.get(cache_key)
        if cached is not None:
            return cached
        resolved = (
            dict(approver) if approver
            else self._approver_by_receipt.get(receipt_id) or self._last_approver
        )
        if not resolved or not resolved.get("pseudonymous_id") or not resolved.get("platform"):
            raise MerchantAgentProtocolVerificationError(
                f"{action} requires the approver who approved this receipt to "
                "sign the ownership proof; this client has none stored from "
                "approve(), so pass approver explicitly"
            )
        body = sign_document(
            {
                "protocol_version": self._body_version(),
                "receipt_id": receipt_id,
                "idempotency_key": key,
                "action": action,
                "requester": {
                    "type": "user",
                    "pseudonymous_id": resolved["pseudonymous_id"],
                    "platform": resolved["platform"],
                },
                "nonce": f"nonce-{uuid.uuid4()}",
                "requested_at": _now_iso(),
                **({"reason": reason} if reason else {}),
                **({"description": description} if description else {}),
                "extensions": {
                    "io.github.jingyao1991.merchant-agent-protocol.reference": {
                        "agent_signing_key": self.keypair.signing_key(self.agent_key_id)
                    }
                },
            },
            self.keypair,
            self.agent_key_id,
        )
        self._receipt_action_bodies[cache_key] = body
        return body

    def cancel(
        self,
        receipt_id: str,
        idempotency_key: Optional[str] = None,
        approver: Optional[Mapping[str, Any]] = None,
        *,
        reason: Optional[str] = None,
    ) -> dict:
        """Cancel with a signed ownership proof (same agent key and
        approver as the approval; taken from approve()/execute() when
        stored, else pass ``approver``). Idempotent; verifies the
        signed cancellation receipt."""
        self._ensure_discovered()
        cancellation = self._request(
            "POST",
            f"{self._actions_url}/cancel",
            self._receipt_action_body("cancel", receipt_id, idempotency_key, approver, reason),
        )
        self._verify_receipt(cancellation, None)
        # Cycle 22: the original completed receipt (or any signed
        # non-cancellation) must not read as cancelled/refunded.
        details = {}
        if isinstance(cancellation, Mapping):
            outcome = cancellation.get("outcome")
            if isinstance(outcome, Mapping) and isinstance(outcome.get("details"), Mapping):
                details = outcome["details"]
        if (
            not isinstance(cancellation, Mapping)
            or cancellation.get("status") != "cancelled"
            or not isinstance(details.get("cancels_receipt_id"), str)
            or not details["cancels_receipt_id"]
            or not _is_money(cancellation.get("amount_charged"))
        ):
            raise MerchantAgentProtocolVerificationError(
                "cancel response is not a signed cancellation receipt"
            )
        return cancellation

    def dispute(
        self,
        receipt_id: str,
        idempotency_key: Optional[str] = None,
        approver: Optional[Mapping[str, Any]] = None,
        *,
        reason: Optional[str] = None,
        description: Optional[str] = None,
    ) -> dict:
        """Open a dispute with a signed ownership proof (see
        :meth:`cancel`). Returns the dispute response/evidence bundle;
        verify its signed contents before relying on them."""
        self._ensure_discovered()
        return self._request(
            "POST",
            f"{self._actions_url}/dispute",
            self._receipt_action_body(
                "dispute", receipt_id, idempotency_key, approver, reason, description
            ),
        )
