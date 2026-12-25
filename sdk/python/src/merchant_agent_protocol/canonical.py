"""Canonical JSON, hashing, and document signing helpers.

Implements spec/CANONICALIZATION.md: the RFC 8785 (JCS) canonical form
restricted to the subset Merchant Agent Protocol signed/hashed objects use (integers only,
no lone surrogates). On that subset the output is byte-identical to
RFC 8785, so this module interoperates with the TypeScript reference
implementation and the conformance validator.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Mapping

from .ed25519 import Ed25519KeyPair, b64url_encode, ed25519_verify
from .signing import decode_base64url_strict, es256_verify, rs256_verify

__all__ = [
    "canonicalize",
    "canonical_json",
    "DuplicateKeyError",
    "parse_json_strict",
    "sha256_hash",
    "commitment_hash",
    "capability_hash",
    "CAPABILITY_SEMANTIC_FIELDS",
    "hashes_equal",
    "sign_document",
    "verify_document",
    "verify_with_signing_key",
]


class DuplicateKeyError(ValueError):
    """Duplicate JSON object key in well-formed JSON text.

    Carries the registered code ``merchant-agent-protocol.validation.duplicate_keys``
    (400, not retryable) that a Merchant Agent Protocol server surfaces for the same
    condition, plus the duplicated (decoded) ``key``.
    """

    code = "merchant-agent-protocol.validation.duplicate_keys"

    def __init__(self, key: str):
        super().__init__(
            f"duplicate JSON object key {key!r}; duplicate keys are "
            "rejected before canonicalization"
        )
        self.key = key


def parse_json_strict(text: str) -> Any:
    """Parse JSON text, rejecting duplicate object keys at any depth.

    Canonical form is defined on the parsed value, and ``json.loads``
    keeps the last duplicate: a business emitting duplicates could
    show this client a different signed document than another
    receiver sees (KNOWN-ISSUES #9). Receivers therefore reject
    duplicates before canonicalization or signature verification.

    Two passes: plain ``json.loads`` first, so malformed JSON raises
    exactly what it raised before; then ``json.loads`` with an
    ``object_pairs_hook`` that refuses a repeated decoded key
    (``"a"`` collides with ``"\\u0061"``). Returns what
    ``json.loads`` returns for duplicate-free input.
    """
    def reject_constant(value):
        # Python's json accepts NaN/Infinity/-Infinity; JSON (and the
        # TypeScript SDK) does not. Reject before canonicalization.
        raise ValueError(f"non-JSON constant {value} is not allowed")

    json.loads(text, parse_constant=reject_constant)

    def hook(pairs: list) -> dict:
        obj: dict = {}
        for key, value in pairs:
            if key in obj:
                raise DuplicateKeyError(key)
            obj[key] = value
        return obj

    return json.loads(text, object_pairs_hook=hook, parse_constant=reject_constant)


def _utf16_sort_key(key: str) -> bytes:
    # RFC 8785 section 3.2.3 sorts object keys by UTF-16 code unit.
    # Encoding as big-endian UTF-16 gives exactly that ordering
    # (surrogate pairs included). Lone surrogates are rejected first.
    return key.encode("utf-16-be")


def _check_string(value: str) -> None:
    for char in value:
        if 0xD800 <= ord(char) <= 0xDFFF:
            raise ValueError("lone surrogates MUST NOT appear in signed/hashed objects")


def _canonical_text(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        _check_string(value)
        # json.dumps with ensure_ascii=False escapes only '"', '\\', and
        # control characters U+0000-U+001F: the minimal escaping of
        # RFC 8785 section 3.2.2.
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, bool):  # unreachable; kept for clarity
        raise TypeError("boolean handled above")
    if isinstance(value, int):
        if abs(value) > 2**53 - 1:
            raise ValueError(
                "integers outside the safe range +/-(2^53-1) MUST NOT appear "
                "in signed/hashed Merchant Agent Protocol objects (spec/CANONICALIZATION.md section 1)"
            )
        return str(value)  # plain decimal; -0 is 0 in Python
    if isinstance(value, float):
        # An integral float on the wire (4500.0) is the integer 4500 under
        # JCS/ECMAScript number semantics and canonicalizes as such; JS
        # implementations cannot distinguish it. Non-integral or unsafe
        # values reject identically everywhere.
        if value.is_integer() and abs(value) <= 2**53 - 1:
            return str(int(value))
        raise ValueError(
            "non-integer numbers MUST NOT appear in signed/hashed Merchant Agent Protocol objects; "
            "use integer minor units (spec/CANONICALIZATION.md section 1)"
        )
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonical_text(item) for item in value) + "]"
    if isinstance(value, Mapping):
        items = []
        for key in value:
            if not isinstance(key, str):
                raise TypeError(f"object keys must be strings, got {type(key).__name__}")
            _check_string(key)
            items.append(key)
        items.sort(key=_utf16_sort_key)
        return "{" + ",".join(
            json.dumps(key, ensure_ascii=False, separators=(",", ":"))
            + ":"
            + _canonical_text(value[key])
            for key in items
        ) + "}"
    raise TypeError(f"value of type {type(value).__name__} is not canonicalizable JSON")


def canonical_json(value: Any) -> str:
    """Return the Merchant Agent Protocol canonical JSON text for ``value``."""
    return _canonical_text(value)


def canonicalize(value: Any) -> bytes:
    """Return the UTF-8 canonical bytes that are hashed and signed."""
    return _canonical_text(value).encode("utf-8")


def sha256_hash(value: Any) -> dict:
    """Schema hash object: SHA-256 of the canonical form of ``value``."""
    return {"algorithm": "sha-256", "value": hashlib.sha256(canonicalize(value)).hexdigest()}


def commitment_hash(quote: Mapping[str, Any]) -> dict:
    """Recompute a quote's ``commitment_hash`` (spec/CANONICALIZATION.md s.3).

    SHA-256 of the canonical quote with ``signature`` and
    ``commitment_hash`` removed.
    """
    rest = {k: v for k, v in quote.items() if k not in ("signature", "commitment_hash")}
    return sha256_hash(rest)


CAPABILITY_SEMANTIC_FIELDS = (
    "capability_id", "version", "action_type", "business", "input_schema",
    "output_schema", "pricing", "commitment", "approval_requirement",
    "data_required", "idempotency", "scopes", "vertical_profiles",
    "error_codes", "deprecated", "deprecation_date",
)


def capability_hash(capability: Mapping[str, Any]) -> dict:
    """SHA-256 of the canonical capability semantic projection (cycle 4).

    Descriptive/volatile fields are excluded; price/consent/identity-bearing
    fields are included. Bound in signed discovery and inside the signed quote.
    """
    projection = {k: capability[k] for k in CAPABILITY_SEMANTIC_FIELDS if k in capability}
    return sha256_hash(projection)


def hashes_equal(a: Any, b: Any) -> bool:
    return (
        isinstance(a, Mapping)
        and isinstance(b, Mapping)
        and set(a.keys()) == {"algorithm", "value"}
        and set(b.keys()) == {"algorithm", "value"}
        and a.get("algorithm") == "sha-256"
        and b.get("algorithm") == "sha-256"
        and isinstance(a.get("value"), str)
        and len(a["value"]) == 64
        and all(c in "0123456789abcdef" for c in a["value"])
        and a.get("value") == b.get("value")
    )


def sign_document(doc: Mapping[str, Any], keypair: Ed25519KeyPair, key_id: str) -> dict:
    """Return a copy of ``doc`` with a schema-shaped Ed25519 ``signature``.

    The signature covers the canonical document with any prior
    ``signature`` field removed (spec/CANONICALIZATION.md section 2).
    """
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    signature = {
        "algorithm": "Ed25519",
        "key_id": key_id,
        "value": b64url_encode(keypair.sign(canonicalize(unsigned))),
        "signed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    return {**unsigned, "signature": signature}


def verify_document(
    doc: Mapping[str, Any],
    public_key: "str | bytes",
    algorithm: "str | None" = None,
) -> bool:
    """Verify ``doc``'s signature against a published ``public_key``.

    Supports Ed25519 (raw 32-byte key), ES256 and RS256 (DER SPKI key;
    spec/CANONICALIZATION.md section 2.1). The algorithm is taken from
    ``signature.algorithm``; pass ``algorithm`` (the algorithm the key
    was published with) to require an exact match, or use
    :func:`verify_with_signing_key`. ``public_key`` is the strict
    unpadded base64url value from a discovery ``signing_keys`` entry
    (or, for Ed25519 only, the raw bytes). Returns False on any
    mismatch or malformed input; never raises for a merely-invalid
    signature.
    """
    sig = doc.get("signature") if isinstance(doc, Mapping) else None
    # Closed signature object: extra fields are unsigned mutable terms.
    if not isinstance(sig, Mapping) or set(sig) - {
            "algorithm", "key_id", "value", "signed_at"}:
        return False
    if not isinstance(sig.get("key_id"), str) or not sig.get("key_id"):
        return False
    if "signed_at" in sig and not isinstance(sig.get("signed_at"), str):
        return False
    sig_algorithm = sig.get("algorithm")
    if sig_algorithm not in ("Ed25519", "ES256", "RS256"):
        return False
    if algorithm is not None and algorithm != sig_algorithm:
        return False
    if not isinstance(sig.get("value"), str):
        return False
    try:
        raw_sig = decode_base64url_strict(sig["value"])
        if isinstance(public_key, str):
            raw_key = decode_base64url_strict(public_key)
        elif sig_algorithm == "Ed25519":
            raw_key = bytes(public_key)
        else:
            return False  # ES256/RS256 keys are published as base64url SPKI
        unsigned = {k: v for k, v in doc.items() if k != "signature"}
        message = canonicalize(unsigned)
        if sig_algorithm == "Ed25519":
            return len(raw_key) == 32 and len(raw_sig) == 64 and ed25519_verify(
                raw_sig, message, raw_key
            )
        if sig_algorithm == "ES256":
            return es256_verify(raw_sig, message, raw_key)
        return rs256_verify(raw_sig, message, raw_key)
    except (ValueError, TypeError):
        return False


def verify_with_signing_key(doc: Mapping[str, Any], key: Mapping[str, Any]) -> bool:
    """Verify against a published ``signing_keys`` entry.

    The entry's ``key_id`` and ``algorithm`` must both match the
    document's signature, so the key is used exactly as published.
    """
    sig = doc.get("signature") if isinstance(doc, Mapping) else None
    if not isinstance(sig, Mapping) or not isinstance(key, Mapping):
        return False
    if sig.get("key_id") != key.get("key_id"):
        return False
    public_key = key.get("public_key")
    if not isinstance(public_key, str):
        return False
    return verify_document(doc, public_key, algorithm=key.get("algorithm"))
