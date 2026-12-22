#!/usr/bin/env python3
"""Merchant Agent Protocol Core Profile 0.1 business server — second independent implementation.

Built clean-room from spec/CORE-PROFILE.md, schemas/*.json and
conformance/vectors/*.json only. Python standard library only; Ed25519 and
the JCS-subset canonicalizer are implemented here (no third-party crypto is
available in stdlib). Sandbox only: fake domain, loopback HTTP, test payment
tokens, in-memory state.
"""
import argparse
import base64
import copy
import hashlib
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote

DOMAIN = "core-independent-python.example.com"
BASE = f"https://{DOMAIN}/merchant-agent-protocol"
CAP_ID = "sandbox.reserve_slot"
CAP_VERSION = "1.0.0"
PRICE_MINOR = 2500
CURRENCY = "USD"
QUOTE_TTL = 600
MAX_BODY = 256 * 1024
RATE_PER_MINUTE = 300
REF_EXT = "io.github.jingyao1991.merchant-agent-protocol.reference"

# ---------------------------------------------------------------- canonical
class CanonicalError(ValueError):
    def __init__(self, field=""):
        super().__init__(f"non-canonical value at {field or '<root>'}")
        self.field = field

def _check_str(s, field):
    for ch in s:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            raise CanonicalError(field)

def _escape(s, field):
    _check_str(s, field)
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"': out.append('\\"')
        elif ch == '\\': out.append('\\\\')
        elif ch == '\b': out.append('\\b')
        elif ch == '\f': out.append('\\f')
        elif ch == '\n': out.append('\\n')
        elif ch == '\r': out.append('\\r')
        elif ch == '\t': out.append('\\t')
        elif o < 0x20: out.append('\\u%04x' % o)
        else: out.append(ch)
    out.append('"')
    return ''.join(out)

def _utf16_key(s):
    # Sort by UTF-16 code units: encode utf-16-be (surrogatepass so lone
    # surrogates sort before being rejected in _escape; they raise there).
    return s.encode('utf-16-be', 'surrogatepass')

def canonicalize(value, field=""):
    if value is None: return "null"
    if value is True: return "true"
    if value is False: return "false"
    if isinstance(value, int):
        if abs(value) > 2**53 - 1: raise CanonicalError(field)
        return str(value)
    if isinstance(value, float):
        # 4500.0 / 1e3 / -0 are integers; anything else is rejected.
        if value != value or value in (float('inf'), float('-inf')):
            raise CanonicalError(field)
        if value != int(value) or abs(value) > 2**53 - 1:
            raise CanonicalError(field)
        return str(int(value))
    if isinstance(value, str): return _escape(value, field)
    if isinstance(value, list):
        return "[" + ",".join(
            canonicalize(v, f"{field}[{i}]") for i, v in enumerate(value)) + "]"
    if isinstance(value, dict):
        parts = []
        for k in sorted(value.keys(), key=_utf16_key):
            if not isinstance(k, str): raise CanonicalError(field)
            parts.append(_escape(k, field) + ":" +
                         canonicalize(value[k], f"{field}.{k}" if field else k))
        return "{" + ",".join(parts) + "}"
    raise CanonicalError(field)

def sha256_hex(value):
    return hashlib.sha256(canonicalize(value).encode('utf-8')).hexdigest()

class DuplicateKeyError(ValueError):
    """Duplicate JSON object key in a request body (any depth)."""
    code = "merchant-agent-protocol.validation.duplicate_keys"
    def __init__(self, key):
        super().__init__(f"duplicate JSON object key {key!r}")
        self.key = key

def parse_json_strict(text):
    """json.loads, rejecting duplicate object keys at any depth.

    Duplicate keys are a parser-divergence hole (last-wins vs
    first-wins receivers see different signed documents), so they
    reject before canonicalization. Two passes: plain loads first so
    malformed JSON keeps its existing error, then loads with an
    object_pairs_hook that refuses a repeated (decoded) key.
    Independent copy of the rule -- this server imports nothing from
    the rest of the repo.
    """
    json.loads(text)
    def hook(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise DuplicateKeyError(key)
            obj[key] = value
        return obj
    return json.loads(text, object_pairs_hook=hook)

def find_noncanonical(value, field=""):
    """Return dotted path of first non-canonical number/string, or None."""
    try:
        canonicalize(value, field)
        return None
    except CanonicalError as e:
        return e.field or field or "<root>"

# ------------------------------------------------------------------ Ed25519
# RFC 8032, extended twisted-Edwards coordinates.
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
_BY = (4 * pow(5, _Q - 2, _Q)) % _Q

def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0: x = (x * _I) % _Q
    if x % 2 != 0: x = _Q - x
    return x

_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, _BX * _BY % _Q)          # extended (X, Y, Z, T)
_IDENT = (0, 1, 1, 0)

def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _Q
    Bv = (P[1] + P[0]) * (Q[1] + Q[0]) % _Q
    C = 2 * _D * P[3] * Q[3] % _Q
    Dv = 2 * P[2] * Q[2] % _Q
    E, F, G, H = (Bv - A) % _Q, (Dv - C) % _Q, (Dv + C) % _Q, (Bv + A) % _Q
    return (E * F % _Q, G * H % _Q, F * G % _Q, E * H % _Q)

def _scalarmult(P, e):
    Q = _IDENT
    while e > 0:
        if e & 1: Q = _add(Q, P)
        P = _add(P, P)
        e >>= 1
    return Q

def _encode_point(P):
    zinv = pow(P[2], _Q - 2, _Q)
    x, y = P[0] * zinv % _Q, P[1] * zinv % _Q
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))

def _decode_point(s):
    if len(s) != 32: raise ValueError("bad point length")
    y = int.from_bytes(s, 'little') & (2**255 - 1)
    sign = (s[31] >> 7) & 1
    if y >= _Q: raise ValueError("y out of range")
    x = _xrecover(y)
    if x & 1 != sign: x = _Q - x
    # Verify on-curve (rejects invalid encodings _xrecover may fabricate).
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise ValueError("point not on curve")
    return (x, y, 1, x * y % _Q)

def _hint(m): return int.from_bytes(hashlib.sha512(m).digest(), 'little')

def ed25519_publickey(seed32):
    h = hashlib.sha512(seed32).digest()
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    return _encode_point(_scalarmult(_B, a))

def ed25519_sign(seed32, msg):
    h = hashlib.sha512(seed32).digest()
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    pub = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:] + msg) % _L
    R = _encode_point(_scalarmult(_B, r))
    S = (r + _hint(R + pub + msg) * a) % _L
    return R + S.to_bytes(32, 'little')

def ed25519_verify(pub32, msg, sig64):
    try:
        if len(pub32) != 32 or len(sig64) != 64: return False
        R_enc, S = sig64[:32], int.from_bytes(sig64[32:], 'little')
        if S >= _L: return False
        A = _decode_point(pub32)
        R = _decode_point(R_enc)
        k = _hint(R_enc + pub32 + msg) % _L
        # [S]B == R + [k]A, compared via canonical encodings.
        return _encode_point(_scalarmult(_B, S)) == \
            _encode_point(_add(R, _scalarmult(A, k)))
    except Exception:
        return False

# ------------------------------------------------------------------- helpers
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
_B64U_RE = re.compile(r'^[A-Za-z0-9_-]+$')
def b64u_decode_strict(s, expect_len=None):
    if not isinstance(s, str) or not _B64U_RE.match(s): raise ValueError("b64u")
    raw = base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
    if b64u(raw) != s: raise ValueError("non-canonical b64u")
    if expect_len is not None and len(raw) != expect_len: raise ValueError("len")
    return raw

def now_dt(): return datetime.now(timezone.utc)
def fmt(dt): return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.') + \
    f"{dt.microsecond // 1000:03d}Z"
def parse_dt(s):
    if not isinstance(s, str): raise ValueError("not a string")
    return datetime.fromisoformat(s.replace('Z', '+00:00'))

class MerchantAgentProtocolError(Exception):
    def __init__(self, code, status, message, retryable=False, field_errors=None,
                 retry_after=None):
        self.code, self.status, self.message = code, status, message
        self.retryable, self.field_errors = retryable, field_errors
        self.retry_after = retry_after
    def body(self):
        b = {"code": self.code, "category": self.code.split('.')[1],
             "message": self.message, "retryable": self.retryable,
             "http_status": self.status, "occurred_at": fmt(now_dt()),
             "correlation_id": str(uuid.uuid4())}
        if self.field_errors: b["field_errors"] = self.field_errors
        if self.retry_after is not None: b["retry_after_seconds"] = self.retry_after
        return b

def err(code, status, msg, **kw): raise MerchantAgentProtocolError(code, status, msg, **kw)

# -------------------------------------------------------------------- state
class State:
    def __init__(self, seed=None):
        self.lock = threading.RLock()
        self.seed = seed or os.urandom(32)
        self.pub = ed25519_publickey(self.seed)
        self.key_id = "core-python-1"
        self.quotes = {}          # quote_id -> quote dict
        self.approvals = {}       # approval_id -> approval dict
        self.approval_by_quote = {}  # quote_id -> approval_id (live/recorded)
        self.consumed = {}        # approval_id -> idempotency_key
        self.nonces = set()
        self.auth_ids = set()     # payment authorization ids recorded
        self.idempotency = {}     # key -> (payload_tuple, receipt)
        self.receipts = {}
        self.rate = {}            # ip -> [timestamps]
        self.capability = self._capability()
        self.discovery = self._discovery()

    def sign(self, obj):
        body = {k: v for k, v in obj.items() if k != 'signature'}
        sig = ed25519_sign(self.seed, canonicalize(body).encode('utf-8'))
        obj = dict(obj)
        obj['signature'] = {"algorithm": "Ed25519", "key_id": self.key_id,
                            "value": b64u(sig), "signed_at": fmt(now_dt())}
        return obj

    def _capability(self):
        cap = {
            "capability_id": CAP_ID, "version": CAP_VERSION,
            "action_type": "reserve", "title": "Reserve a sandbox slot",
            "description": "Sandbox capability of the independent Python Core "
                           "implementation; no real booking or charge.",
            "business": {"domain": DOMAIN, "legal_name": "Core Python Sandbox"},
            "input_schema": {
                "type": "object", "additionalProperties": False,
                "properties": {
                    "item_id": {"type": "string", "minLength": 1},
                    "quantity": {"type": "integer", "minimum": 1, "maximum": 4},
                },
                "required": ["item_id"],
            },
            "output_schema": {
                "type": "object", "additionalProperties": False,
                "properties": {"confirmation_code": {"type": "string"}},
                "required": ["confirmation_code"],
            },
            "pricing": {"model": "fixed", "currency": CURRENCY,
                        "fixed_amount": {"amount_minor": PRICE_MINOR,
                                         "currency": CURRENCY},
                        "notes": "fixed_amount is per unit; quote price = "
                                 "fixed_amount x quantity (default 1)."},
            "commitment": {"binding_quote": True,
                           "hold_duration_seconds": QUOTE_TTL,
                           "cancellation_policy": "Free cancellation via the "
                           "human fallback until the slot starts; sandbox, "
                           "no real charge."},
            "approval_requirement": "user_approval",
            "data_required": [{
                "field": "user.pseudonymous_id",
                "purpose": "Identify the approving user pseudonymously",
                "required": True, "retention_days": 400}],
            "idempotency": {"required": True, "key_ttl_seconds": 604800},
            "rate_limits": {"requests_per_minute": RATE_PER_MINUTE,
                            "burst": RATE_PER_MINUTE},
            "scopes": [{"id": "sandbox.reserve", "change": "write",
                        "reversibility": "time_limited",
                        "personal_data": "pseudonymous"}],
            "error_codes": [
                "merchant-agent-protocol.validation.unknown_capability",
                "merchant-agent-protocol.validation.invalid_parameters",
                "merchant-agent-protocol.validation.missing_idempotency_key",
                "merchant-agent-protocol.validation.idempotency_key_reuse",
                "merchant-agent-protocol.validation.unknown_critical_field",
                "merchant-agent-protocol.validation.non_canonical_number",
                "merchant-agent-protocol.consent.commitment_hash_mismatch",
                "merchant-agent-protocol.consent.quote_expired",
                "merchant-agent-protocol.consent.cap_mismatch",
                "merchant-agent-protocol.payment.payment_authorization_invalid",
                "merchant-agent-protocol.capacity.no_capacity",
            ],
            "extensions": {REF_EXT: {"example_input": {"item_id": "sandbox-slot",
                                                       "quantity": 1}}},
        }
        cap["capability_hash"] = {"algorithm": "sha-256",
                                  "value": sha256_hex(capability_projection(cap))}
        return cap

    def _discovery(self):
        now = now_dt()
        doc = {
            "merchant_agent_protocol_version": "0.1", "protocol_versions": ["0.1"],
            "business": {"legal_name": "Core Python Sandbox",
                         "display_name": "Core Python Sandbox",
                         "domain": DOMAIN},
            "signing_keys": [{
                "key_id": self.key_id, "algorithm": "Ed25519",
                "public_key": b64u(self.pub), "status": "active",
                "valid_from": fmt(now - timedelta(days=1)),
                "valid_until": fmt(now + timedelta(days=365))}],
            "endpoints": {"capabilities": f"{BASE}/capabilities",
                          "actions": f"{BASE}/actions"},
            "capabilities": [{"capability_id": CAP_ID, "version": CAP_VERSION,
                              "capability_hash": self.capability["capability_hash"]}],
            "supported_action_types": ["reserve"],
            "conformance_level": "L3",
            "policies": {"data_use_url": f"https://{DOMAIN}/privacy",
                         "retention_days": 400,
                         "rate_limits": {"requests_per_minute": RATE_PER_MINUTE,
                                         "burst": RATE_PER_MINUTE}},
            "human_fallback": {"url": f"https://{DOMAIN}/support",
                               "support_email": f"support@{DOMAIN}"},
            "updated_at": fmt(now),
            "scopes_supported": self.capability["scopes"],
            "extensions_supported": [],
            "conversation_policy": {"ai_disclosure_required": True,
                                    "human_handoff_available": True},
            "graceful_gaps": {
                "unsupported": [
                    {"action": a, "reason": "Extension-tier in the Core Profile",
                     "alternative": f"https://{DOMAIN}/support"}
                    for a in ("cancel", "modify", "refund", "dispute",
                              "subscribe", "account_access", "grants",
                              "event_subscriptions", "support_conversation")],
                "feedback_email": f"support@{DOMAIN}"},
        }
        return self.sign(doc)

PROJECTION_FIELDS = ["capability_id", "version", "action_type", "business",
    "input_schema", "output_schema", "pricing", "commitment",
    "approval_requirement", "data_required", "idempotency", "scopes",
    "vertical_profiles", "error_codes", "deprecated", "deprecation_date"]

def capability_projection(cap):
    return {k: cap[k] for k in PROJECTION_FIELDS if k in cap}

# ------------------------------------------------------------- input schema
def validate_parameters(params, schema):
    """Closed-object validation against our capability input_schema subset."""
    errors = []
    if not isinstance(params, dict):
        return [{"field": "parameters", "issue": "must be an object"}]
    props = schema.get("properties", {})
    for k in params:
        if k not in props:
            errors.append({"field": k, "issue": "unknown field"})
    for k in schema.get("required", []):
        if k not in params:
            errors.append({"field": k, "issue": "required"})
    for k, v in params.items():
        if k not in props: continue
        spec = props[k]
        t = spec.get("type")
        if t == "string":
            if not isinstance(v, str):
                errors.append({"field": k, "issue": "must be a string"}); continue
            if len(v) < spec.get("minLength", 0):
                errors.append({"field": k, "issue": "too short"})
            if "pattern" in spec and not re.search(spec["pattern"], v):
                errors.append({"field": k, "issue": "pattern mismatch"})
            if "enum" in spec and v not in spec["enum"]:
                errors.append({"field": k, "issue": "not an allowed value"})
        elif t == "integer":
            if isinstance(v, bool) or not isinstance(v, (int, float)) or \
                    (isinstance(v, float) and v != int(v)):
                errors.append({"field": k, "issue": "must be an integer"}); continue
            if v < spec.get("minimum", -2**63) or v > spec.get("maximum", 2**63):
                errors.append({"field": k, "issue": "out of range"})
        elif t == "boolean" and not isinstance(v, bool):
            errors.append({"field": k, "issue": "must be a boolean"})
    return errors

# ------------------------------------------------------------ closed objects
APPROVAL_FIELDS = {"approval_id", "quote_id", "capability_id", "business",
    "grant_id", "commitment_hash", "approver", "approved_at", "expires_at",
    "single_use", "nonce", "scope", "approval_method",
    "payment_authorization", "protocol_version", "signature", "extensions",
    "signer", "mandate"}
NESTED_CLOSED = {
    "business": {"domain", "legal_name"},
    "commitment_hash": {"algorithm", "value"},
    "approver": {"type", "pseudonymous_id", "platform"},
    "scope": {"max_amount", "data_fields_consented", "purpose"},
    "signature": {"algorithm", "key_id", "value", "signed_at"},
    "signer": {"authority", "platform_domain", "key_id", "algorithm",
               "client_id", "public_key"},
    "payment_authorization": {"authorization_id", "quote_id", "business",
        "payer", "purpose", "valid_until", "mandate_ref", "method",
        "provider", "token_reference", "amount_cap", "commitment_hash",
        "status", "grant_id"},
}
MONEY_FIELDS = {"amount_minor", "currency"}
EXT_KEY_RE = re.compile(r'^[a-z0-9-]+(\.[a-z0-9-]+)+$')

def check_closed(obj, allowed, path=""):
    if not isinstance(obj, dict):
        err("merchant-agent-protocol.validation.invalid_approval", 400, f"{path or 'object'} must be an object")
    for k in obj:
        if k not in allowed:
            err("merchant-agent-protocol.validation.unknown_critical_field", 400,
                f"unknown critical field {path + '.' if path else ''}{k}",
                field_errors=[{"field": f"{path}.{k}" if path else k,
                               "issue": "unknown critical field"}])

def check_money(m, path):
    check_closed(m, MONEY_FIELDS, path)
    if not isinstance(m.get("amount_minor"), int) or isinstance(m.get("amount_minor"), bool) \
            or m["amount_minor"] < 0 or not re.match(r'^[A-Z]{3}$', str(m.get("currency", ""))):
        err("merchant-agent-protocol.validation.invalid_approval", 400, f"{path} is not valid money")

def money_eq(a, b):
    return isinstance(a, dict) and isinstance(b, dict) and \
        a.get("amount_minor") == b.get("amount_minor") and \
        a.get("currency") == b.get("currency")

# ------------------------------------------------------------------ handlers
class App:
    def __init__(self, state): self.s = state

    # -- lifecycle ------------------------------------------------------
    def quote(self, body):
        s = self.s
        cap_id = body.get("capability_id")
        if cap_id != CAP_ID:
            err("merchant-agent-protocol.validation.unknown_capability", 404,
                f"unknown capability {cap_id!r}")
        params = body.get("parameters")
        bad = find_noncanonical(params, "parameters") if params is not None else None
        if bad:
            err("merchant-agent-protocol.validation.non_canonical_number", 400,
                f"non-canonical number at {bad}",
                field_errors=[{"field": bad, "issue": "non-canonical number"}])
        errors = validate_parameters(params, s.capability["input_schema"])
        if errors:
            err("merchant-agent-protocol.validation.invalid_parameters", 400,
                "parameters failed validation", field_errors=errors)
        params = copy.deepcopy(params)
        if isinstance(params.get("quantity"), float):
            params["quantity"] = int(params["quantity"])
        qty = params.get("quantity", 1)
        total = PRICE_MINOR * qty
        now = now_dt(); expires = now + timedelta(seconds=QUOTE_TTL)
        q = {
            "quote_id": str(uuid.uuid4()), "capability_id": CAP_ID,
            "business": {"domain": DOMAIN, "legal_name": "Core Python Sandbox"},
            "status": "quoted", "issued_at": fmt(now), "expires_at": fmt(expires),
            "parameters": params,
            "price": {"amount_minor": total, "currency": CURRENCY},
            "line_items": [{"description": "Sandbox slot reservation",
                            "quantity": qty,
                            "unit_amount": {"amount_minor": PRICE_MINOR,
                                            "currency": CURRENCY},
                            "amount": {"amount_minor": total,
                                       "currency": CURRENCY}}],
            "taxes_included": True,
            "terms": {"summary": f"Reserve sandbox slot {params['item_id']} "
                                 f"x{qty} for {total} {CURRENCY} minor units.",
                      "cancellation_policy": s.capability["commitment"]["cancellation_policy"],
                      "cancellation_deadline": fmt(expires),
                      "refund_policy": "Full refund via human fallback; sandbox.",
                      "terms_url": f"https://{DOMAIN}/terms"},
            "hold": {"hold_id": f"hold_{uuid.uuid4()}", "expires_at": fmt(expires)},
            "data_required": copy.deepcopy(s.capability["data_required"]),
            "payment": {"required": True, "methods": ["card_wallet", "card"],
                        "amount_cap": {"amount_minor": total, "currency": CURRENCY},
                        "timing": "on_execute"},
            "approval_requirement": "user_approval",
            "capability_version": CAP_VERSION,
            "capability_hash": s.capability["capability_hash"],
            "protocol_version": "0.1",
        }
        q["commitment_hash"] = {"algorithm": "sha-256", "value": sha256_hex(q)}
        q = s.sign(q)
        with s.lock:
            s.quotes[q["quote_id"]] = q
        return q

    def approve(self, body):
        s = self.s
        a = body
        bad = find_noncanonical(a)
        if bad:
            err("merchant-agent-protocol.validation.non_canonical_number", 400,
                f"non-canonical number at {bad}",
                field_errors=[{"field": bad, "issue": "non-canonical number"}])
        check_closed(a, APPROVAL_FIELDS)
        for name, allowed in NESTED_CLOSED.items():
            if name in a and a[name] is not None:
                check_closed(a[name], allowed, name)
        if isinstance(a.get("scope"), dict) and "max_amount" in a["scope"]:
            check_money(a["scope"]["max_amount"], "scope.max_amount")
        pa = a.get("payment_authorization")
        if isinstance(pa, dict):
            if "amount_cap" in pa: check_money(pa["amount_cap"], "payment_authorization.amount_cap")
            if "commitment_hash" in pa:
                check_closed(pa["commitment_hash"], MONEY_FIELDS | {"algorithm", "value"},
                             "payment_authorization.commitment_hash")
            if "business" in pa: check_closed(pa["business"], NESTED_CLOSED["business"],
                                              "payment_authorization.business")
            if "payer" in pa: check_closed(pa["payer"], {"pseudonymous_id", "platform"},
                                           "payment_authorization.payer")
        # extensions: reverse-domain keys; reference ext is identity-bearing, closed
        agent_key = None
        exts = a.get("extensions")
        if exts is not None:
            if not isinstance(exts, dict):
                err("merchant-agent-protocol.validation.invalid_approval", 400, "extensions must be an object")
            for k in exts:
                if not EXT_KEY_RE.match(k):
                    err("merchant-agent-protocol.validation.unknown_critical_field", 400,
                        f"extension key {k!r} is not reverse-domain")
            if REF_EXT in exts:
                ref = exts[REF_EXT]
                check_closed(ref, {"agent_signing_key"}, f"extensions.{REF_EXT}")
                agent_key = ref.get("agent_signing_key")
                if agent_key is not None:
                    check_closed(agent_key, {"key_id", "algorithm", "public_key", "status"},
                                 "agent_signing_key")
        if "protocol_version" in a and a["protocol_version"] != "0.1":
            err("merchant-agent-protocol.validation.unsupported_version", 400,
                f"unsupported protocol_version {a['protocol_version']!r}")
        # extension-tier consent forms are refused, not half-honoured
        if "grant_id" in a or "mandate" in a or \
                a.get("approval_method") == "delegated_mandate" or \
                (isinstance(a.get("approver"), dict) and a["approver"].get("type") == "delegate"):
            err("merchant-agent-protocol.consent.delegated_approval_not_supported", 403,
                "grant/mandate/delegate approval is extension-tier in the Core Profile")
        signer = a.get("signer")
        if signer is not None:
            if not isinstance(signer, dict) or signer.get("authority") != "self_asserted":
                err("merchant-agent-protocol.consent.signer_authority_unverifiable", 403,
                    "platform-bound signer authority cannot be resolved here")
        # required shape
        for f in ("approval_id", "quote_id", "capability_id", "business",
                  "commitment_hash", "approver", "approved_at", "expires_at",
                  "single_use", "nonce", "scope", "approval_method", "signature"):
            if f not in a:
                err("merchant-agent-protocol.validation.invalid_approval", 400, f"missing {f}",
                    field_errors=[{"field": f, "issue": "required"}])
        if a["single_use"] is not True:
            err("merchant-agent-protocol.validation.invalid_approval", 400, "single_use must be true")
        if not isinstance(a["nonce"], str) or len(a["nonce"]) < 16:
            err("merchant-agent-protocol.validation.invalid_approval", 400, "nonce must be >= 16 chars")
        try:
            uuid.UUID(str(a["approval_id"])); uuid.UUID(str(a["quote_id"]))
            approved_at, expires_at = parse_dt(a["approved_at"]), parse_dt(a["expires_at"])
        except Exception:
            err("merchant-agent-protocol.validation.invalid_approval", 400, "bad id or timestamp")
        now = now_dt()
        with s.lock:
            q = s.quotes.get(a["quote_id"])
            if q is None:
                err("merchant-agent-protocol.validation.unknown_quote", 404, "unknown quote")
            if parse_dt(q["expires_at"]) <= now:
                err("merchant-agent-protocol.consent.quote_expired", 410, "quote has expired")
            if a["commitment_hash"] != q["commitment_hash"] or \
                    a["capability_id"] != q["capability_id"] or \
                    not isinstance(a["business"], dict) or \
                    a["business"].get("domain") != q["business"]["domain"] or \
                    ("legal_name" in a["business"] and
                     a["business"]["legal_name"] != q["business"].get("legal_name")):
                err("merchant-agent-protocol.consent.commitment_hash_mismatch", 403,
                    "approval does not match the live quote commitment")
            if abs((now - approved_at).total_seconds()) > 300:
                if approved_at < now:
                    err("merchant-agent-protocol.consent.approval_expired", 410,
                        "approved_at is not fresh (outside +/-5 minutes)")
                err("merchant-agent-protocol.validation.invalid_approval", 400,
                    "approved_at is in the future beyond tolerance")
            if expires_at <= now or expires_at > parse_dt(q["expires_at"]):
                err("merchant-agent-protocol.consent.approval_expired", 410,
                    "approval expires_at must be in the future and <= quote expiry")
            approver = a["approver"]
            if not isinstance(approver, dict) or approver.get("type") != "user" or \
                    not approver.get("pseudonymous_id") or not approver.get("platform"):
                err("merchant-agent-protocol.validation.invalid_approval", 400,
                    "approver must be {type:user, pseudonymous_id, platform}")
            if q["approval_requirement"] == "strong_approval" and \
                    a["approval_method"] not in ("biometric", "passkey"):
                err("merchant-agent-protocol.consent.strong_approval_required", 403,
                    "strong approval requires biometric or passkey")
            if a["approval_method"] not in ("explicit_confirmation", "biometric", "passkey"):
                err("merchant-agent-protocol.validation.invalid_approval", 400, "unknown approval_method")
            scope = a["scope"]
            if not isinstance(scope, dict) or "max_amount" not in scope or \
                    "data_fields_consented" not in scope:
                err("merchant-agent-protocol.validation.invalid_approval", 400, "scope incomplete")
            if not money_eq(scope["max_amount"], q["payment"]["amount_cap"]):
                err("merchant-agent-protocol.consent.cap_mismatch", 403,
                    "scope.max_amount must exactly equal quote amount_cap")
            declared = {d["field"] for d in q["data_required"]}
            required = {d["field"] for d in q["data_required"] if d["required"]}
            consented = scope["data_fields_consented"]
            if not isinstance(consented, list) or len(set(consented)) != len(consented):
                err("merchant-agent-protocol.validation.invalid_approval", 400,
                    "data_fields_consented must be a unique list")
            if not required.issubset(set(consented)):
                err("merchant-agent-protocol.consent.required_data_not_consented", 403,
                    "required data fields were not consented to")
            if not set(consented).issubset(declared):
                err("merchant-agent-protocol.policy.data_overcollection", 403,
                    "consented data exceeds the declared set")
            # payment binding floor
            if q["payment"]["required"]:
                self._check_payment(a, q, now)
            elif pa is not None:
                err("merchant-agent-protocol.payment.binding_mismatch", 403,
                    "payment authorization presented for a no-payment quote")
            # replay / one live approval per quote
            if a["approval_id"] in s.approvals or a["nonce"] in s.nonces:
                err("merchant-agent-protocol.consent.approval_replay", 409,
                    "approval_id or nonce already recorded")
            prior_id = s.approval_by_quote.get(q["quote_id"])
            if prior_id and prior_id not in s.consumed:
                prior = s.approvals[prior_id]
                if parse_dt(prior["expires_at"]) > now:
                    err("merchant-agent-protocol.consent.approval_already_recorded", 409,
                        "quote already has a live approval")
            if prior_id and prior_id in s.consumed:
                err("merchant-agent-protocol.consent.approval_already_recorded", 409,
                    "quote already executed under a prior approval")
            # signature vs presented agent key (identity-bearing, closed above)
            self._verify_approval_signature(a, agent_key, signer)
            if pa is not None and pa.get("authorization_id") in s.auth_ids:
                err("merchant-agent-protocol.payment.authorization_reused", 409,
                    "payment authorization already recorded")
            s.approvals[a["approval_id"]] = copy.deepcopy(a)
            s.approval_by_quote[q["quote_id"]] = a["approval_id"]
            s.nonces.add(a["nonce"])
            if pa is not None:
                s.auth_ids.add(pa["authorization_id"])
            return copy.deepcopy(a)

    def _check_payment(self, a, q, now):
        pa = a.get("payment_authorization")
        if not isinstance(pa, dict):
            err("merchant-agent-protocol.payment.payment_authorization_invalid", 403,
                "payment_authorization is required for this quote")
        for f in ("authorization_id", "method", "token_reference", "amount_cap",
                  "commitment_hash", "status", "purpose", "valid_until"):
            if f not in pa:
                err("merchant-agent-protocol.payment.payment_authorization_invalid", 403,
                    f"payment_authorization missing {f}")
        if "grant_id" in pa or "mandate_ref" in pa:
            err("merchant-agent-protocol.consent.delegated_approval_not_supported", 403,
                "grant/mandate-backed payment is extension-tier")
        if pa["commitment_hash"] != q["commitment_hash"]:
            err("merchant-agent-protocol.payment.binding_mismatch", 403,
                "payment authorization is bound to a different commitment")
        if not money_eq(pa["amount_cap"], q["payment"]["amount_cap"]):
            err("merchant-agent-protocol.payment.cap_mismatch", 403,
                "payment amount_cap must exactly equal quote amount_cap")
        if pa["method"] not in q["payment"]["methods"]:
            err("merchant-agent-protocol.payment.payment_authorization_invalid", 403,
                "payment method not among quote methods")
        if pa["status"] != "authorized":
            err("merchant-agent-protocol.payment.payment_authorization_invalid", 403,
                "payment authorization status is not authorized")
        if "quote_id" in pa and pa["quote_id"] != q["quote_id"]:
            err("merchant-agent-protocol.payment.binding_mismatch", 403, "payment quote_id mismatch")
        if "business" in pa and (not isinstance(pa["business"], dict) or
                pa["business"].get("domain") != q["business"]["domain"]):
            err("merchant-agent-protocol.payment.binding_mismatch", 403, "payment payee mismatch")
        if "payer" in pa and (not isinstance(pa["payer"], dict) or
                pa["payer"].get("pseudonymous_id") != a["approver"].get("pseudonymous_id")):
            err("merchant-agent-protocol.payment.binding_mismatch", 403, "payment payer mismatch")
        try:
            valid_until = parse_dt(pa["valid_until"])
        except Exception:
            err("merchant-agent-protocol.payment.payment_authorization_invalid", 403, "bad valid_until")
        if valid_until <= now:
            err("merchant-agent-protocol.payment.authorization_expired", 410,
                "payment authorization has expired")
        if valid_until > parse_dt(a["expires_at"]) or valid_until > parse_dt(q["expires_at"]):
            err("merchant-agent-protocol.payment.binding_mismatch", 403,
                "payment valid_until exceeds approval/quote expiry")
        token = pa["token_reference"]
        if not isinstance(token, str) or not token or \
                re.fullmatch(r'[0-9][0-9 \-]{11,}[0-9]', token):
            err("merchant-agent-protocol.payment.payment_authorization_invalid", 403,
                "token_reference must be an opaque provider token, never raw credentials")
        # Sandbox gate (CORE-PROFILE): this whole server is a sandbox
        # capability, so only tok_test_*/tok_sandbox_* instruments succeed;
        # arbitrary opaque tokens are refused.
        if not re.fullmatch(r"tok_(test|sandbox)_[A-Za-z0-9_-]+", token):
            err("merchant-agent-protocol.payment.payment_authorization_invalid", 403,
                "test environment accepts only sandbox payment tokens (tok_test_*/tok_sandbox_*)")

    def _verify_approval_signature(self, a, agent_key, signer):
        sig = a.get("signature")
        if not isinstance(agent_key, dict):
            err("merchant-agent-protocol.consent.invalid_signature", 403,
                "agent signing key not presented; signature cannot be verified")
        if agent_key.get("algorithm") != "Ed25519" or \
                agent_key.get("status", "active") != "active" or \
                not agent_key.get("key_id"):
            err("merchant-agent-protocol.consent.invalid_signature", 403,
                "agent signing key must be an active Ed25519 key")
        if signer is not None:
            if signer.get("key_id") != agent_key.get("key_id") or \
                    signer.get("algorithm") != "Ed25519" or \
                    ("public_key" in signer and
                     signer["public_key"] != agent_key.get("public_key")):
                err("merchant-agent-protocol.consent.signer_authority_unverifiable", 403,
                    "signer claim does not match the presented agent key")
        if not isinstance(sig, dict) or sig.get("algorithm") != "Ed25519" or \
                sig.get("key_id") != agent_key.get("key_id"):
            err("merchant-agent-protocol.consent.invalid_signature", 403,
                "signature algorithm/key_id does not match agent key")
        try:
            pub = b64u_decode_strict(agent_key["public_key"], 32)
            raw_sig = b64u_decode_strict(sig["value"], 64)
        except Exception:
            err("merchant-agent-protocol.consent.invalid_signature", 403,
                "agent key or signature is not strict unpadded base64url")
        body = {k: v for k, v in a.items() if k != 'signature'}
        if not ed25519_verify(pub, canonicalize(body).encode('utf-8'), raw_sig):
            err("merchant-agent-protocol.consent.invalid_signature", 403,
                "approval signature does not verify")

    def execute(self, body):
        s = self.s
        key = body.get("idempotency_key")
        if not isinstance(key, str) or not key:
            err("merchant-agent-protocol.validation.missing_idempotency_key", 400,
                "idempotency_key is required")
        payload = (body.get("quote_id"), body.get("approval_id"))
        with s.lock:
            if key in s.idempotency:
                prior_payload, receipt = s.idempotency[key]
                if prior_payload != payload:
                    err("merchant-agent-protocol.validation.idempotency_key_reuse", 409,
                        "idempotency key reused with a different payload")
                return copy.deepcopy(receipt)
            q = s.quotes.get(body.get("quote_id"))
            if q is None:
                err("merchant-agent-protocol.validation.unknown_quote", 404, "unknown quote")
            a = s.approvals.get(body.get("approval_id"))
            if a is None:
                err("merchant-agent-protocol.validation.unknown_approval", 404, "unknown approval")
            if a["quote_id"] != q["quote_id"] or \
                    a["commitment_hash"] != q["commitment_hash"]:
                err("merchant-agent-protocol.consent.commitment_hash_mismatch", 403,
                    "approval is not bound to this quote")
            if a["approval_id"] in s.consumed:
                err("merchant-agent-protocol.consent.approval_replay", 409,
                    "approval already consumed by a different idempotency key")
            now = now_dt()
            if parse_dt(q["expires_at"]) <= now:
                err("merchant-agent-protocol.consent.quote_expired", 410, "quote has expired")
            if parse_dt(a["expires_at"]) <= now:
                err("merchant-agent-protocol.consent.approval_expired", 410, "approval has expired")
            if not money_eq(a["scope"]["max_amount"], q["payment"]["amount_cap"]):
                err("merchant-agent-protocol.consent.cap_mismatch", 403, "cap equality violated")
            confirmation = "PY-" + uuid.uuid4().hex[:10].upper()
            receipt = {
                "receipt_id": str(uuid.uuid4()), "quote_id": q["quote_id"],
                "approval_id": a["approval_id"], "capability_id": CAP_ID,
                "business": q["business"],
                "commitment_hash": q["commitment_hash"],
                "status": "completed", "executed_at": fmt(now),
                "idempotency_key": key,
                "outcome": {"summary": "Sandbox slot reserved.",
                            "details": {"confirmation_code": confirmation,
                                        "parameters": q["parameters"]}},
                "amount_charged": q["price"],
                "line_items": q["line_items"],
                "references": {"confirmation_code": confirmation,
                               "business_reference": confirmation,
                               "payment_reference": "sandbox-payment-" + confirmation},
                "terms_snapshot": {
                    "cancellation_policy": q["terms"]["cancellation_policy"],
                    "refund_policy": q["terms"].get("refund_policy", ""),
                    "terms_url": q["terms"]["terms_url"]},
                "dispute": {"window_ends_at": fmt(now + timedelta(days=30)),
                            "route_url": f"https://{DOMAIN}/support"},
                "support": {"url": f"https://{DOMAIN}/support",
                            "email": f"support@{DOMAIN}"},
                "protocol_version": "0.1",
            }
            pa = a.get("payment_authorization")
            if pa is not None:
                receipt["payment_authorization_id"] = pa["authorization_id"]
            receipt = s.sign(receipt)
            # write-ahead semantics within the lock: record before returning
            s.idempotency[key] = (payload, receipt)
            s.receipts[receipt["receipt_id"]] = receipt
            s.consumed[a["approval_id"]] = key
            return copy.deepcopy(receipt)

    def receipt(self, receipt_id):
        with self.s.lock:
            r = self.s.receipts.get(receipt_id)
        if r is None:
            err("merchant-agent-protocol.validation.unknown_receipt", 404, "unknown receipt")
        return copy.deepcopy(r)

# ---------------------------------------------------------------- HTTP layer
def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *args): pass

        def _send(self, status, obj, extra=None):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Merchant-Agent-Protocol-Protocol-Version", "0.1")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _fail(self, e):
            extra = {}
            if e.retry_after is not None:
                extra["Retry-After"] = str(e.retry_after)
            self._send(e.status, e.body(), extra)

        def _rate_limit(self):
            s = app.s; now = time.time()
            with s.lock:
                hits = [t for t in s.rate.get(self.client_address[0], [])
                        if now - t < 60]
                if len(hits) >= RATE_PER_MINUTE:
                    s.rate[self.client_address[0]] = hits
                    retry = max(1, int(60 - (now - hits[0])) + 1)
                    err("merchant-agent-protocol.policy.rate_limited", 429, "rate limit exceeded",
                        retryable=True, retry_after=retry)
                hits.append(now)
                s.rate[self.client_address[0]] = hits

        def _negotiate(self):
            v = self.headers.get("Merchant-Agent-Protocol-Protocol-Version")
            if v is not None and v.strip() != "0.1":
                err("merchant-agent-protocol.validation.unsupported_version", 400,
                    f"unsupported Merchant-Agent-Protocol-Protocol-Version {v!r}")
            ext = self.headers.get("Merchant-Agent-Protocol-Extensions")
            if ext:
                for entry in ext.split(','):
                    entry = entry.strip()
                    if not entry: continue
                    parts = [p.strip() for p in entry.split(';')]
                    if "required" in parts[1:]:
                        err("merchant-agent-protocol.validation.unsupported_extension", 400,
                            f"required extension {parts[0]!r} is not supported; "
                            "supported: none")

        def _read_json_body(self):
            ctype = (self.headers.get("Content-Type") or "").split(';')[0].strip()
            if ctype != "application/json":
                err("merchant-agent-protocol.validation.malformed_json", 400,
                    "Content-Type must be application/json")
            origin = self.headers.get("Origin")
            if origin:
                host = urlparse(origin).netloc
                if host and host != self.headers.get("Host") and host != DOMAIN:
                    err("merchant-agent-protocol.policy.cross_origin_forbidden", 403,
                        "cross-origin mutating request refused")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                err("merchant-agent-protocol.validation.malformed_json", 400, "bad Content-Length")
            if length > MAX_BODY:
                # drain a bounded amount so the connection stays sane
                remaining = min(length, MAX_BODY + 65536)
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk: break
                    remaining -= len(chunk)
                err("merchant-agent-protocol.validation.request_too_large", 413,
                    "request body exceeds 256 KiB")
            raw = self.rfile.read(length) if length else b""
            try:
                body = parse_json_strict(raw.decode('utf-8'))
            except DuplicateKeyError as e:
                err("merchant-agent-protocol.validation.duplicate_keys", 400,
                    f"request body contains duplicate JSON object key "
                    f"{e.key!r}; duplicate keys are rejected")
            except Exception:
                err("merchant-agent-protocol.validation.malformed_json", 400, "malformed JSON")
            if not isinstance(body, dict):
                err("merchant-agent-protocol.validation.malformed_json", 400,
                    "request body must be a JSON object")
            return body

        def _dispatch(self, method):
            try:
                self._rate_limit()
                self._negotiate()
                path = urlparse(self.path).path
                if method == "GET" and path == "/.well-known/merchant-agent-protocol.json":
                    self._send(200, app.s.discovery,
                               {"Cache-Control": "public, max-age=300"})
                elif method == "GET" and path == "/merchant-agent-protocol/capabilities":
                    self._send(200, {"capabilities": [app.s.capability]})
                elif method == "POST" and path == "/merchant-agent-protocol/actions/quote":
                    self._send(200, app.quote(self._read_json_body()))
                elif method == "POST" and path == "/merchant-agent-protocol/actions/approve":
                    self._send(200, app.approve(self._read_json_body()))
                elif method == "POST" and path == "/merchant-agent-protocol/actions/execute":
                    self._send(200, app.execute(self._read_json_body()))
                elif method == "GET" and path.startswith("/merchant-agent-protocol/actions/receipts/"):
                    rid = unquote(path[len("/merchant-agent-protocol/actions/receipts/"):])
                    if not rid or '/' in rid:
                        err("merchant-agent-protocol.validation.unknown_route", 404, "unknown route")
                    self._send(200, app.receipt(rid),
                               {"Cache-Control": "no-store",
                                "Referrer-Policy": "no-referrer"})
                else:
                    if method == "POST":
                        # still enforce transport floor on unknown mutating routes
                        try: self._read_json_body()
                        except MerchantAgentProtocolError as e:
                            if e.code != "merchant-agent-protocol.validation.malformed_json" or \
                                    (self.headers.get("Content-Type") or "") \
                                    .split(';')[0].strip() == "application/json":
                                raise
                    err("merchant-agent-protocol.validation.unknown_route", 404, "unknown route")
            except MerchantAgentProtocolError as e:
                self._fail(e)
            except BrokenPipeError:
                pass
            except Exception:
                try:
                    self._fail(MerchantAgentProtocolError("merchant-agent-protocol.transient.internal_error", 503,
                                        "internal error", retryable=True))
                except Exception:
                    pass

        def do_GET(self): self._dispatch("GET")
        def do_POST(self): self._dispatch("POST")
        def do_PUT(self): self._dispatch("PUT")
        def do_DELETE(self): self._dispatch("DELETE")
        def do_PATCH(self): self._dispatch("PATCH")
    return Handler

def serve(port, seed=None, host=None):
    state = State(seed)
    # Loopback by default; HOST explicitly opts into network exposure (R10).
    bind_host = host or os.environ.get("HOST", "").strip() or "127.0.0.1"
    server = ThreadingHTTPServer((bind_host, port), make_handler(App(state)))
    return server

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("PORT", "8787")))
    args = ap.parse_args()
    seed = bytes.fromhex(os.environ["MERCHANT_AGENT_PROTOCOL_SEED_HEX"]) \
        if os.environ.get("MERCHANT_AGENT_PROTOCOL_SEED_HEX") else None
    srv = serve(args.port, seed)
    print(f"listening on http://{srv.server_address[0]}:{args.port} domain={DOMAIN}",
          flush=True)
    srv.serve_forever()
