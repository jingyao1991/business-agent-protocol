"""ES256 / RS256 verification (spec/CANONICALIZATION.md section 2.1).

Verify-only, stdlib-only: the Python SDK signs Ed25519 (see ed25519.py)
but must verify businesses that sign ES256 (ECDSA P-256 + SHA-256,
JOSE raw R||S signature) or RS256 (RSASSA-PKCS1-v1_5 + SHA-256,
RSA modulus >= 2048 bits). For both, the published ``public_key`` is
strict unpadded base64url of the DER SubjectPublicKeyInfo (SPKI).

The DER parser is deliberately strict -- definite minimal lengths, no
trailing bytes, exact algorithm OIDs, on-curve P-256 point, minimal
RSA integers -- because a lenient parser is a parser differential
against other verifiers. Verification of other parties' signatures
exposes no secret; the pure-Python arithmetic here is not used for
signing and need not be constant-time.
"""

from __future__ import annotations

import hashlib
import re
from typing import Tuple

from .ed25519 import b64url_decode, b64url_encode

__all__ = [
    "SIGNING_ALGORITHMS",
    "decode_base64url_strict",
    "es256_verify",
    "rs256_verify",
]

SIGNING_ALGORITHMS = ("Ed25519", "ES256", "RS256")

_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")


def decode_base64url_strict(value: object) -> bytes:
    """Decode strict unpadded base64url; raise ValueError on any defect.

    Rejects padding, non-alphabet characters, impossible lengths, and
    non-canonical trailing bits (re-encoding must round-trip).
    """
    if not isinstance(value, str) or not value or len(value) % 4 == 1:
        raise ValueError("not strict unpadded base64url")
    if not _B64URL.match(value):
        raise ValueError("not strict unpadded base64url")
    raw = b64url_decode(value)
    if b64url_encode(raw) != value:
        raise ValueError("non-canonical base64url trailing bits")
    return raw


# --- minimal strict DER -----------------------------------------------------

def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    """Return (tag, content, next_offset) for one DER TLV at ``offset``."""
    if offset + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise ValueError("multi-byte DER tags not accepted in SPKI")
    first_len = data[offset + 1]
    if first_len < 0x80:
        length, header = first_len, 2
    elif first_len == 0x80:
        raise ValueError("indefinite DER length not accepted")
    else:
        n = first_len & 0x7F
        if n == 0 or n > 2 or offset + 2 + n > len(data):
            raise ValueError("bad DER length")
        if data[offset + 2] == 0:
            raise ValueError("non-minimal DER length")
        length = int.from_bytes(data[offset + 2:offset + 2 + n], "big")
        if length < 0x80:
            raise ValueError("non-minimal DER length (long form for short length)")
        header = 2 + n
    start = offset + header
    if start + length > len(data):
        raise ValueError("truncated DER content")
    return tag, data[start:start + length], start + length


def _expect(data: bytes, offset: int, tag: int) -> Tuple[bytes, int]:
    got, content, nxt = _read_tlv(data, offset)
    if got != tag:
        raise ValueError(f"expected DER tag {tag:#04x}, got {got:#04x}")
    return content, nxt


def _oid(content: bytes) -> str:
    if not content:
        raise ValueError("empty OID")
    parts = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    if content[-1] & 0x80:
        raise ValueError("truncated OID arc")
    return ".".join(str(p) for p in parts)


def _parse_spki(der: bytes) -> Tuple[str, bytes, bytes]:
    """Return (algorithm OID, parameters TLV content+tag, subjectPublicKey)."""
    body, end = _expect(der, 0, 0x30)
    if end != len(der):
        raise ValueError("trailing bytes after SPKI")
    alg, body_pos = _expect(body, 0, 0x30)
    oid_content, alg_pos = _expect(alg, 0, 0x06)
    params = alg[alg_pos:]  # raw TLV of parameters, if any
    if params:
        _, _, p_end = _read_tlv(params, 0)
        if p_end != len(params):
            raise ValueError("trailing bytes in SPKI algorithm parameters")
    bits, pos = _expect(body, body_pos, 0x03)
    if pos != len(body):
        raise ValueError("trailing bytes inside SPKI")
    if not bits or bits[0] != 0:
        raise ValueError("SPKI subjectPublicKey must have 0 unused bits")
    return _oid(oid_content), params, bits[1:]


def _der_integer(content: bytes) -> int:
    if not content:
        raise ValueError("empty DER integer")
    if content[0] & 0x80:
        raise ValueError("negative DER integer not accepted for RSA key")
    if len(content) > 1 and content[0] == 0 and not content[1] & 0x80:
        raise ValueError("non-minimal DER integer")
    return int.from_bytes(content, "big")


# --- ES256: ECDSA over NIST P-256 -------------------------------------------

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P256_P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P) % _P256_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P256_P) % _P256_P
    x3 = (slope * slope - x1 - x2) % _P256_P
    return x3, (slope * (x1 - x3) - y1) % _P256_P


def _ec_mul(k: int, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


def es256_verify(signature: bytes, message: bytes, public_key_spki: bytes) -> bool:
    """Verify a 64-byte JOSE raw R||S ES256 signature. False on any defect."""
    try:
        if len(signature) != 64:
            return False
        oid, params, point = _parse_spki(public_key_spki)
        if oid != "1.2.840.10045.2.1":  # id-ecPublicKey
            return False
        param_oid, p_end = _expect(params, 0, 0x06)
        if p_end != len(params) or _oid(param_oid) != "1.2.840.10045.3.1.7":  # P-256
            return False
        if len(point) != 65 or point[0] != 0x04:
            return False
        qx = int.from_bytes(point[1:33], "big")
        qy = int.from_bytes(point[33:65], "big")
        if qx >= _P256_P or qy >= _P256_P:
            return False
        if (qy * qy - (qx * qx * qx + _P256_A * qx + _P256_B)) % _P256_P != 0:
            return False  # point not on P-256
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        if not (1 <= r < _P256_N and 1 <= s < _P256_N):
            return False
        z = int.from_bytes(hashlib.sha256(message).digest(), "big")
        w = pow(s, -1, _P256_N)
        check = _ec_add(_ec_mul(z * w % _P256_N, _P256_G),
                        _ec_mul(r * w % _P256_N, (qx, qy)))
        return check is not None and check[0] % _P256_N == r
    except (ValueError, IndexError):
        return False


# --- RS256: RSASSA-PKCS1-v1_5 with SHA-256 ----------------------------------

_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def rs256_verify(signature: bytes, message: bytes, public_key_spki: bytes) -> bool:
    """Verify an RS256 signature (modulus >= 2048 bits). False on any defect."""
    try:
        oid, params, key_bytes = _parse_spki(public_key_spki)
        if oid != "1.2.840.113549.1.1.1":  # rsaEncryption
            return False
        if params != b"\x05\x00":  # parameters MUST be NULL
            return False
        body, end = _expect(key_bytes, 0, 0x30)
        if end != len(key_bytes):
            return False
        n_content, pos = _expect(body, 0, 0x02)
        e_content, pos = _expect(body, pos, 0x02)
        if pos != len(body):
            return False
        modulus = _der_integer(n_content)
        exponent = _der_integer(e_content)
        bits = modulus.bit_length()
        if bits < 2048 or modulus % 2 == 0:
            return False
        if exponent < 3 or exponent % 2 == 0 or exponent >= modulus:
            return False
        k = (bits + 7) // 8
        if len(signature) != k:
            return False
        sig_int = int.from_bytes(signature, "big")
        if sig_int >= modulus:
            return False
        digest_info = _SHA256_DIGEST_INFO_PREFIX + hashlib.sha256(message).digest()
        expected = (b"\x00\x01" + b"\xff" * (k - len(digest_info) - 3)
                    + b"\x00" + digest_info)
        return pow(sig_int, exponent, modulus).to_bytes(k, "big") == expected
    except (ValueError, IndexError, OverflowError):
        return False
