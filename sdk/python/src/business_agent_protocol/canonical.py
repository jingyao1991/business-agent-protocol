"""Canonical JSON, hashing, and document signing helpers.

Implements spec/CANONICALIZATION.md: the RFC 8785 (JCS) canonical form
restricted to the subset BAP signed/hashed objects use (integers only,
no lone surrogates). On that subset the output is byte-identical to
RFC 8785, so this module interoperates with the TypeScript reference
implementation and the conformance validator.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Mapping

from .ed25519 import Ed25519KeyPair, b64url_decode, b64url_encode, ed25519_verify

__all__ = [
    "canonicalize",
    "canonical_json",
    "sha256_hash",
    "commitment_hash",
    "capability_hash",
    "CAPABILITY_SEMANTIC_FIELDS",
    "hashes_equal",
    "sign_document",
    "verify_document",
]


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
                "in signed/hashed BAP objects (spec/CANONICALIZATION.md section 1)"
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
            "non-integer numbers MUST NOT appear in signed/hashed BAP objects; "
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
    """Return the BAP canonical JSON text for ``value``."""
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
        and a.get("algorithm") == "sha-256"
        and b.get("algorithm") == "sha-256"
        and isinstance(a.get("value"), str)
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


def verify_document(doc: Mapping[str, Any], public_key: "str | bytes") -> bool:
    """Verify ``doc``'s Ed25519 signature against a raw public key.

    ``public_key`` is the base64url-encoded raw 32-byte key as published
    in a discovery document's ``signing_keys`` (or the raw bytes).
    Returns False on any mismatch or malformed input; never raises for
    a merely-invalid signature.
    """
    sig = doc.get("signature") if isinstance(doc, Mapping) else None
    if not isinstance(sig, Mapping):
        return False
    if sig.get("algorithm") != "Ed25519" or not isinstance(sig.get("value"), str):
        return False
    try:
        raw_key = b64url_decode(public_key) if isinstance(public_key, str) else bytes(public_key)
        raw_sig = b64url_decode(sig["value"])
        unsigned = {k: v for k, v in doc.items() if k != "signature"}
        return ed25519_verify(raw_sig, canonicalize(unsigned), raw_key)
    except (ValueError, TypeError):
        return False
