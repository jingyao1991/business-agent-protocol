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
from datetime import datetime, timezone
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
        if isinstance(body, Mapping):
            self.code = body.get("code")
            self.category = body.get("category")
            message = body.get("message") or json.dumps(body)
        else:
            self.code = None
            self.category = None
            message = str(body)
        super().__init__(f"HTTP {status} {self.code or ''}: {message}".strip())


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
    if key.get("valid_from") is not None:
        valid_from = _parse_iso(key.get("valid_from"))
        signed0 = _parse_iso(signed_at)
        if valid_from is None or signed0 is None or signed0 < valid_from:
            return f"signing key {key_id} was not yet valid at the {kind} body timestamp"
    if status == "active":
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


def money_equal(a: Any, b: Any) -> bool:
    """Exact money equality: same minor units and same currency."""
    return (
        isinstance(a, Mapping) and isinstance(b, Mapping)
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


def format_money(money: Any) -> str:
    """Human-readable money from integer minor units: {4500,'USD'} ->
    'USD 45.00'. Assumes 2-decimal currencies; zero-decimal currencies
    (JPY/KRW/...) render the raw minor amount so a price is never
    silently misstated."""
    if not _is_money(money):
        return f"{(money or {}).get('amount_minor')} {(money or {}).get('currency')} (invalid money)"
    if money["currency"] in ("JPY", "KRW", "VND", "CLP", "ISK"):
        return f"{money['currency']} {money['amount_minor']}"
    return f"{money['currency']} {money['amount_minor'] // 100}.{money['amount_minor'] % 100:02d}"


def approval_preview(quote: Mapping[str, Any]) -> dict:
    """Everything an approval surface must render, from a verified quote:
    business, price, worst-case cap, terms, cancellation, expiry,
    approval requirement, data shared, and the exact commitment hash to
    pass back to approve(). Includes a plain-text rendering. Pure
    function; approves nothing. Mirrors the TypeScript SDK."""
    business = (quote.get("business") or {}).get("legal_name") or \
        (quote.get("business") or {}).get("domain") or "unknown business"
    data_required = [d.get("field") for d in quote.get("data_required") or []]
    lines = [
        f"{business} — {quote.get('capability_id')}",
        f"Price: {format_money(quote['price'])} "
        f"(max charge {format_money(quote['payment']['amount_cap'])})",
        f"Terms: {quote['terms']['summary']}",
        f"Cancellation: {quote['terms']['cancellation_policy']}",
        f"Expires: {quote.get('expires_at')}",
        f"Approval required: {quote.get('approval_requirement')}",
        f"Data shared: {', '.join(data_required) if data_required else 'none'}",
        f"Commitment hash: {quote['commitment_hash']['value']}",
    ]
    return {
        "business": business,
        "capability_id": quote.get("capability_id"),
        "price": format_money(quote["price"]),
        "max_charge": format_money(quote["payment"]["amount_cap"]),
        "terms_summary": quote["terms"]["summary"],
        "cancellation_policy": quote["terms"]["cancellation_policy"],
        "expires_at": quote.get("expires_at"),
        "approval_requirement": quote.get("approval_requirement"),
        "data_required": data_required,
        "commitment_hash": quote["commitment_hash"],
        "text": "\n".join(lines),
    }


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
        self.timeout = timeout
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
            for name, value in {**self.headers, **(extra_headers or {})}.items()
            if name.lower() != PROTOCOL_VERSION_HEADER.lower()
        }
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
                # Strict: duplicate keys at any depth reject before
                # any signature/hash check reads the document
                # (KNOWN-ISSUES #9); never present it for approval.
                return parse_json_strict(response.read().decode("utf-8"))
        except DuplicateKeyError as err:
            raise MerchantAgentProtocolVerificationError(
                f"business response from {url} contains duplicate JSON "
                f"keys (merchant-agent-protocol.validation.duplicate_keys, key {err.key!r}); "
                "refusing the document"
            ) from None
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", "replace")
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
        entries: dict[str, dict] = {}
        for entry in doc.get("signing_keys") or []:
            if not isinstance(entry, Mapping) or entry.get("algorithm") not in ("Ed25519", "ES256", "RS256"):
                continue
            key_id, public_key = entry.get("key_id"), entry.get("public_key")
            if not key_id or not public_key:
                continue
            if key_id in entries:
                raise MerchantAgentProtocolVerificationError(
                    f"discovery document publishes signing key {key_id!r} more than once"
                )
            entries[key_id] = dict(entry)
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
        return doc

    def _ensure_discovered(self) -> None:
        if self.discovery is None:
            self.discover()

    def capabilities(self) -> list:
        """List the business's typed capabilities."""
        self._ensure_discovered()
        result = self._request("GET", self._capabilities_url)
        caps = list(result.get("capabilities") or []) if isinstance(result, Mapping) else list(result)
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
        return quote

    def _verify_quote(self, quote: Mapping[str, Any]) -> None:
        if not isinstance(quote, Mapping):
            raise MerchantAgentProtocolVerificationError("quote is not a JSON object")
        if not hashes_equal(quote.get("commitment_hash"), commitment_hash(quote)):
            raise MerchantAgentProtocolVerificationError(
                "quote commitment_hash does not recompute from the quote contents"
            )
        self._verify_business_doc(quote, "quote", "quote")
        expires = _parse_iso(quote.get("expires_at"))
        if expires is None or expires < datetime.now(timezone.utc):
            raise MerchantAgentProtocolVerificationError(
                f"quote {quote.get('quote_id')} expired at {quote.get('expires_at')}"
            )
        violation = quote_terms_violation(quote)
        if violation is not None:
            raise MerchantAgentProtocolVerificationError(violation)
        self._check_document_version(quote, "quote")
        listed = next((c for c in (self.discovery or {}).get("capabilities") or []
                       if c.get("capability_id") == quote.get("capability_id")), None)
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
        if purpose and "purpose" not in scope_doc:
            scope_doc["purpose"] = purpose
        payment = None
        if payment_authorization is not None:
            payment = dict(payment_authorization)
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
        approver = self._approver_by_approval.get(approval_id)
        if approver is not None and isinstance(receipt, Mapping):
            self._approver_by_receipt[receipt["receipt_id"]] = approver
        return receipt

    def _verify_receipt(self, receipt: Any, expected_hash: Optional[Mapping[str, Any]]) -> None:
        if not isinstance(receipt, Mapping):
            raise MerchantAgentProtocolVerificationError("receipt is not a JSON object")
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
        if isinstance(status, Mapping):
            for event in status.get("lifecycle_events") or []:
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
