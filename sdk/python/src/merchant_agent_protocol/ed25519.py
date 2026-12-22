"""Ed25519 signing and verification (RFC 8032).

Backend selection:

1. If the ``cryptography`` package is installed
   (``pip install merchant-agent-protocol[crypto]``), it is used for all
   signing and verification. This is the recommended production path.
2. Otherwise a bundled pure-Python implementation is used so the SDK
   stays stdlib-only.

WARNING -- pure-Python fallback: the fallback below is a straightforward
RFC 8032 implementation written for interoperability and testing. It is
NOT constant-time and has not been audited. Do not rely on it to protect
long-lived production signing keys against side-channel attackers;
install the ``crypto`` extra (or sign in your platform's key service)
for production. Verification of other parties' signatures with the
fallback does not expose your keys.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Optional

__all__ = [
    "Ed25519KeyPair",
    "generate_keypair",
    "ed25519_sign",
    "ed25519_verify",
    "b64url_encode",
    "b64url_decode",
    "USING_CRYPTOGRAPHY",
]

try:  # Optional production backend; absence is not an error.
    from cryptography.exceptions import InvalidSignature as _InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _CryptoPrivateKey,
        Ed25519PublicKey as _CryptoPublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (
        Encoding as _Encoding,
        PublicFormat as _PublicFormat,
    )

    USING_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - depends on environment
    USING_CRYPTOGRAPHY = False


def b64url_encode(data: bytes) -> str:
    """Base64url without padding, as used on the Merchant Agent Protocol wire."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise TypeError("base64url value must be a string")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---------------------------------------------------------------------------
# Pure-Python Ed25519 fallback (RFC 8032). See module warning: not
# constant-time, not audited; for interoperability/testing when the
# `cryptography` package is unavailable.
# ---------------------------------------------------------------------------

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
_IDENTITY = (0, 1, 1, 0)  # extended coordinates (X, Y, Z, T), x=X/Z, y=Y/Z


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise ValueError("point is not on the Ed25519 curve")
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_BASE = (_BX, _BY, 1, (_BX * _BY) % _Q)


def _point_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (2 * _D * t1 * t2) % _Q
    d = (2 * z1 * z2) % _Q
    e, f, g, h = (b - a) % _Q, (d - c) % _Q, (d + c) % _Q, (b + a) % _Q
    return (e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q


def _point_double(p):
    x1, y1, z1, _t1 = p
    a = (x1 * x1) % _Q
    b = (y1 * y1) % _Q
    c = (2 * z1 * z1) % _Q
    d = (-a) % _Q
    e = ((x1 + y1) * (x1 + y1) - a - b) % _Q
    g = (d + b) % _Q
    f = (g - c) % _Q
    h = (d - b) % _Q
    return (e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q


def _scalarmult(p, e: int):
    result = _IDENTITY
    addend = p
    while e:
        if e & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        e >>= 1
    return result


def _encode_point(p) -> bytes:
    x, y, z, _t = p
    z_inv = pow(z, _Q - 2, _Q)
    ax, ay = (x * z_inv) % _Q, (y * z_inv) % _Q
    bits = [(ay >> i) & 1 for i in range(255)] + [ax & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(data: bytes):
    if len(data) != 32:
        raise ValueError("encoded Ed25519 point must be 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _Q:
        raise ValueError("encoded Ed25519 point has y >= p")
    x = _xrecover(y)  # returns the even x
    if (x & 1) != (data[31] >> 7):
        x = _Q - x
    # On-curve check: -x^2 + y^2 == 1 + d x^2 y^2 (mod q).
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise ValueError("point is not on the Ed25519 curve")
    return x, y, 1, (x * y) % _Q


def _clamped_scalar_and_prefix(seed: bytes):
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 63
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little"), h[32:]


def _pure_public_key(seed: bytes) -> bytes:
    a, _prefix = _clamped_scalar_and_prefix(seed)
    return _encode_point(_scalarmult(_BASE, a))


def _pure_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _clamped_scalar_and_prefix(seed)
    public = _encode_point(_scalarmult(_BASE, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_encoded = _encode_point(_scalarmult(_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_encoded + public + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_encoded + s.to_bytes(32, "little")


def _pure_verify(signature: bytes, message: bytes, public_key: bytes) -> bool:
    if len(signature) != 64 or len(public_key) != 32:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    try:
        r_point = _decode_point(signature[:32])
        a_point = _decode_point(public_key)
    except ValueError:
        return False
    # Reject small-order public keys (order dividing the cofactor 8):
    # [8]A must not be the identity.
    if _encode_point(_scalarmult(a_point, 8)) == _encode_point(_IDENTITY):
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
    ) % _L
    # RFC 8032 verification equation: [S]B == R + [k]A.
    return _encode_point(_scalarmult(_BASE, s)) == _encode_point(
        _point_add(r_point, _scalarmult(a_point, k))
    )


# ---------------------------------------------------------------------------
# Public API (uses `cryptography` when available, else the fallback above)
# ---------------------------------------------------------------------------


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with the 32-byte Ed25519 seed; returns 64 bytes."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    if USING_CRYPTOGRAPHY:
        return _CryptoPrivateKey.from_private_bytes(seed).sign(message)
    return _pure_sign(seed, message)


def ed25519_verify(signature: bytes, message: bytes, public_key: bytes) -> bool:
    """Verify an Ed25519 signature against a raw 32-byte public key."""
    if len(signature) != 64 or len(public_key) != 32:
        return False
    if USING_CRYPTOGRAPHY:
        try:
            _CryptoPublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except (_InvalidSignature, ValueError):
            return False
    return _pure_verify(signature, message, public_key)


class Ed25519KeyPair:
    """An Ed25519 keypair identified by its 32-byte seed.

    The seed is secret key material: keep it in your platform's key
    service, never send it to a business. Only ``public_key`` (raw or
    base64url) goes on the wire.
    """

    def __init__(self, seed: bytes):
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        self._seed = bytes(seed)
        if USING_CRYPTOGRAPHY:
            self._public_key = (
                _CryptoPrivateKey.from_private_bytes(self._seed)
                .public_key()
                .public_bytes(_Encoding.Raw, _PublicFormat.Raw)
            )
        else:
            self._public_key = _pure_public_key(self._seed)

    @classmethod
    def generate(cls) -> "Ed25519KeyPair":
        return cls(secrets.token_bytes(32))

    @classmethod
    def from_seed(cls, seed: bytes) -> "Ed25519KeyPair":
        return cls(seed)

    @property
    def public_key(self) -> bytes:
        """Raw 32-byte public key."""
        return self._public_key

    @property
    def public_key_b64url(self) -> str:
        """Base64url raw public key, as published in ``signing_keys``."""
        return b64url_encode(self._public_key)

    def sign(self, message: bytes) -> bytes:
        return ed25519_sign(self._seed, message)

    def signing_key(self, key_id: str, use: Optional[str] = None) -> dict:
        """Schema-shaped ``signing_keys`` entry for this keypair."""
        entry = {
            "key_id": key_id,
            "algorithm": "Ed25519",
            "public_key": self.public_key_b64url,
            "status": "active",
        }
        if use is not None:
            entry["use"] = use
        return entry


def generate_keypair() -> Ed25519KeyPair:
    return Ed25519KeyPair.generate()
