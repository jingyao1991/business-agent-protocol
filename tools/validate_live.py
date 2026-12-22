#!/usr/bin/env python3
"""Validate a live Merchant Agent Protocol server against the normative schemas.

Runs the full lifecycle against a running business server and validates
every response object against schemas/*.schema.json (discovery, capability,
quote, approval, receipt, lifecycle-event, error, dispute-evidence), plus
signature and commitment_hash verification per spec/CANONICALIZATION.md.
This is the proof that the reference implementation emits exactly the
schema-shaped objects — schemas are the normative source of truth.

Usage:
    node reference/typescript/src/server.ts &        # :8787
    python3 tools/validate_live.py [base-url]        # default http://127.0.0.1:8787

Exit: 0 = all pass, 1 = failures, 2 = setup error.
Requires: jsonschema (pip install jsonschema). Ed25519 signing/verification
is implemented in pure Python below (RFC 8032 reference algorithm) so no
crypto dependency is needed; it is test tooling, not production crypto.
"""
import base64
import hashlib
import json
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:
    print("ERROR: jsonschema is not installed. Run: pip install jsonschema", file=sys.stderr)
    sys.exit(2)

ROOT = Path(__file__).resolve().parent.parent

# --- canonical JSON (spec/CANONICALIZATION.md: JCS-compatible subset) ------
# Reuse the Python SDK's canonicalizer: UTF-16 code-unit key sort (Python's
# sort_keys is code-point order, which diverges for astral-plane keys),
# safe-integer-only, lone-surrogate rejection. Proven byte-identical to the
# Node implementations by tools/interop_test.py.
sys.path.insert(0, str(ROOT / "sdk/python/src"))
from merchant_agent_protocol.canonical import canonicalize as _canonicalize, parse_json_strict  # noqa: E402


def canonical(value) -> bytes:
    return _canonicalize(value)


def sha256_hash(value) -> dict:
    return {"algorithm": "sha-256", "value": hashlib.sha256(canonical(value)).hexdigest()}


def commitment_hash(quote) -> dict:
    rest = {k: v for k, v in quote.items() if k not in ("signature", "commitment_hash")}
    return sha256_hash(rest)


# --- pure-Python Ed25519 (RFC 8032 reference algorithm, test tooling) ------

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_B = (_xrecover(_BY), _BY)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return x3, y3


def _scalarmult(P, e):
    if e == 0:
        return 0, 1
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encodeint(y):
    return y.to_bytes(32, "little")


def _encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decodeint(s):
    return int.from_bytes(s, "little")


def _decodepoint(s):
    y = sum(((s[i // 8] >> (i % 8)) & 1) << i for i in range(255))
    x = _xrecover(y)
    if x & 1 != (s[31] >> 7):
        x = _Q - x
    return x, y


def _hint(m):
    h = hashlib.sha512(m).digest()
    return sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(512))


def ed25519_keypair(seed: bytes):
    h = hashlib.sha512(seed).digest()
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    public = _encodepoint(_scalarmult(_B, a))
    return public, (seed, public, a, h)


def ed25519_sign(message: bytes, secret) -> bytes:
    seed, public, a, h = secret
    r = _hint(h[32:64] + message)
    R = _scalarmult(_B, r)
    S = (r + _hint(_encodepoint(R) + public + message) * a) % _L
    return _encodepoint(R) + _encodeint(S)


def ed25519_verify(signature: bytes, message: bytes, public: bytes) -> bool:
    if len(signature) != 64 or len(public) != 32:
        return False
    R = _decodepoint(signature[:32])
    A = _decodepoint(public)
    S = _decodeint(signature[32:])
    if S >= _L:
        return False
    h = _hint(signature[:32] + public + message)
    return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verify_doc(doc, public_key_b64url: str) -> bool:
    sig = doc.get("signature") or {}
    if sig.get("algorithm") != "Ed25519":
        return False
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    return ed25519_verify(b64url_decode(sig["value"]), canonical(unsigned),
                          b64url_decode(public_key_b64url))


def sign_doc(doc, key_id, secret):
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    return {**unsigned, "signature": {
        "algorithm": "Ed25519",
        "key_id": key_id,
        "value": b64url(ed25519_sign(canonical(unsigned), secret)),
        "signed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }}


# --- schema validation ------------------------------------------------------

def load_schemas():
    schemas, store = {}, {}
    for path in sorted((ROOT / "schemas").glob("*.schema.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        schemas[path.name[: -len(".schema.json")]] = doc
        if "$id" in doc:
            store[doc["$id"]] = doc
    return schemas, store


def make_validator(schema, store):
    try:
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012

        registry = Registry().with_resources(
            (uri, Resource.from_contents(doc, default_specification=DRAFT202012))
            for uri, doc in store.items()
        )
        return Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())
    except ImportError:
        from jsonschema import RefResolver

        resolver = RefResolver(base_uri=schema.get("$id", ""), referrer=schema, store=store)
        return Draft202012Validator(schema, resolver=resolver, format_checker=FormatChecker())


# --- live flow ----------------------------------------------------------------

def main():
    base = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8787").rstrip("/")
    schemas, store = load_schemas()
    validators = {name: make_validator(doc, store) for name, doc in schemas.items()}
    failures = []
    total = 0

    def check(name, ok, detail=""):
        nonlocal total
        total += 1
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))
        if not ok:
            failures.append(name)

    def check_schema(name, schema_name, instance):
        errors = sorted(validators[schema_name].iter_errors(instance),
                        key=lambda e: list(e.absolute_path))
        detail = "; ".join(
            f"{'.'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
            for e in errors[:5])
        check(f"{name} validates against {schema_name}.schema.json", not errors, detail)
        return not errors

    def call(method, path, body=None):
        req = urllib.request.Request(
            base + path, method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as res:
                # Strict: duplicate keys reject before schema/signature
                # checks read the document (KNOWN-ISSUES #9).
                return res.status, parse_json_strict(res.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, parse_json_strict(err.read().decode("utf-8"))

    # Canonicalization test vector (spec/CANONICALIZATION.md section 3).
    vector = {"quote_id": "11111111-1111-4111-8111-111111111111",
              "capability_id": "appointment.reserve", "status": "quoted",
              "price": {"amount_minor": 4500, "currency": "USD"},
              "parameters": {"party_size": 1, "service_id": "haircut",
                             "starts_at": "2030-01-01T10:00:00.000Z"},
              "expires_at": "2030-01-01T10:05:00.000Z"}
    check("canonicalization test vector matches spec/CANONICALIZATION.md",
          commitment_hash(vector)["value"] ==
          "0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8")

    # Discovery
    status, discovery = call("GET", "/.well-known/merchant-agent-protocol.json")
    check("discovery served", status == 200, f"HTTP {status}")
    check_schema("discovery document", "discovery", discovery)
    signing_key = discovery["signing_keys"][0]
    business_key = signing_key["public_key"]
    check("discovery signature verifies", verify_doc(discovery, business_key))
    capabilities_path = urlparse(discovery["endpoints"]["capabilities"]).path
    actions_path = urlparse(discovery["endpoints"]["actions"]).path.rstrip("/")

    # Capabilities
    status, caps = call("GET", capabilities_path)
    check("capabilities listed", status == 200 and len(caps.get("capabilities", [])) > 0)
    capability = caps["capabilities"][0]
    check_schema("capability", "capability", capability)

    # Quote
    example = capability["extensions"]["io.github.jingyao1991.merchant-agent-protocol.reference"]["example_input"]
    parameters = {**example}
    if "starts_at" in parameters:
        # Only appointment-style capabilities take starts_at; sending
        # undeclared fields is data over-collection and servers reject it.
        parameters["starts_at"] = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat().replace("+00:00", "Z")
    status, quote = call("POST", f"{actions_path}/quote",
                         {"capability_id": capability["capability_id"], "parameters": parameters})
    check("quote issued", status == 200, f"HTTP {status}: {quote}")
    check_schema("quote", "quote", quote)
    check("quote commitment_hash recomputes", commitment_hash(quote) == quote["commitment_hash"])
    check("quote signature verifies", verify_doc(quote, business_key))

    # Error shape
    status, error = call("POST", f"{actions_path}/quote",
                         {"capability_id": "does.not_exist", "parameters": {}})
    check("unknown capability rejected", status >= 400, f"HTTP {status}")
    check_schema("error", "error", error)

    # Approval (agent-signed, schema-shaped)
    agent_public, agent_secret = ed25519_keypair(uuid.uuid4().bytes + uuid.uuid4().bytes)
    # Canonical cap: scope.max_amount and payment amount_cap must each
    # exactly equal quote.payment.amount_cap.
    cap = quote["payment"]["amount_cap"]
    purpose = ("deposit" if quote.get("parameters", {}).get("payment_plan") == "deposit"
               or quote["payment"].get("timing") == "deposit_then_balance"
               else "full_payment")
    approval = sign_doc({
        "approval_id": str(uuid.uuid4()),
        "quote_id": quote["quote_id"],
        "capability_id": capability["capability_id"],
        "business": quote["business"],
        "commitment_hash": quote["commitment_hash"],
        "approver": {"type": "user", "pseudonymous_id": "user_validate_live",
                     "platform": "validate-live"},
        "approved_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "expires_at": quote["expires_at"],
        "single_use": True,
        "nonce": f"nonce-{uuid.uuid4()}",
        "scope": {"max_amount": cap,
                  "data_fields_consented": ["user.pseudonymous_id"],
                  "purpose": "live schema validation"},
        "approval_method": "explicit_confirmation",
        "payment_authorization": {
            "authorization_id": f"auth_{uuid.uuid4()}",
            "quote_id": quote["quote_id"],
            "business": quote["business"],
            "payer": {"pseudonymous_id": "user_validate_live",
                      "platform": "validate-live"},
            "purpose": purpose,
            "valid_until": quote["expires_at"],
            "method": "card_wallet",
            "provider": "validate-live",
            "token_reference": "tok_test_validate_live_only",
            "amount_cap": cap,
            "commitment_hash": quote["commitment_hash"],
            "status": "authorized",
        },
        "extensions": {"io.github.jingyao1991.merchant-agent-protocol.reference": {"agent_signing_key": {
            "key_id": "validate-live-1", "algorithm": "Ed25519",
            "public_key": b64url(agent_public), "status": "active"}}},
    }, "validate-live-1", agent_secret)
    check_schema("approval (as sent)", "approval", approval)
    status, recorded = call("POST", f"{actions_path}/approve", approval)
    check("approval accepted", status == 200, f"HTTP {status}: {recorded}")
    check_schema("approval (as recorded)", "approval", recorded)

    # Execute + receipt
    execute_body = {"quote_id": quote["quote_id"], "approval_id": approval["approval_id"],
                    "idempotency_key": f"exec_{uuid.uuid4()}"}
    status, receipt = call("POST", f"{actions_path}/execute", execute_body)
    check("execute succeeds", status in (200, 201), f"HTTP {status}: {receipt}")
    check_schema("receipt", "receipt", receipt)
    check("receipt signature verifies", verify_doc(receipt, business_key))
    check("receipt commitment_hash matches quote",
          receipt["commitment_hash"] == quote["commitment_hash"])

    status, replay = call("POST", f"{actions_path}/execute", execute_body)
    check("idempotent replay returns same receipt",
          status == 200 and replay["receipt_id"] == receipt["receipt_id"])
    check_schema("receipt (replay)", "receipt", replay)

    status, fetched = call("GET", f"{actions_path}/receipts/{receipt['receipt_id']}")
    check("receipt retrievable", status == 200)
    check_schema("receipt (fetched)", "receipt", fetched)

    # Status + lifecycle events
    status, status_doc = call("GET", f"{actions_path}/status/{receipt['receipt_id']}")
    check("status follow-up", status == 200 and status_doc.get("status") == "completed")
    events = status_doc.get("lifecycle_events", [])
    check("lifecycle events present", len(events) > 0)
    for event in events:
        check_schema(f"lifecycle event {event.get('event_type')}", "lifecycle-event", event)
        check(f"lifecycle event {event.get('event_type')} signature verifies",
              verify_doc(event, business_key))

    # Signed cancel/dispute ownership proof (same agent key + approver).
    def receipt_action(action, receipt_id, **extra):
        return sign_doc({
            "receipt_id": receipt_id,
            "idempotency_key": f"{action}_{uuid.uuid4()}",
            "action": action,
            "requester": {"type": "user",
                          "pseudonymous_id": "user_validate_live",
                          "platform": "validate-live"},
            "nonce": f"nonce-{uuid.uuid4()}",
            "requested_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            **extra,
            "extensions": {"io.github.jingyao1991.merchant-agent-protocol.reference": {"agent_signing_key": {
                "key_id": "validate-live-1", "algorithm": "Ed25519",
                "public_key": b64url(agent_public), "status": "active"}}},
        }, "validate-live-1", agent_secret)

    # Dispute evidence bundle
    status, dispute = call("POST", f"{actions_path}/dispute",
                           receipt_action("dispute", receipt["receipt_id"],
                                          reason="charged_incorrectly",
                                          description="live schema validation"))
    check("dispute opened", status in (200, 201), f"HTTP {status}: {dispute}")
    check_schema("dispute evidence bundle", "dispute-evidence", dispute)

    # Cancel
    status, cancellation = call("POST", f"{actions_path}/cancel",
                                receipt_action("cancel", receipt["receipt_id"]))
    check("cancel succeeds", status in (200, 201) and cancellation.get("status") == "cancelled")
    check_schema("cancellation receipt", "receipt", cancellation)
    check("cancellation signature verifies", verify_doc(cancellation, business_key))

    print(f"\n{total - len(failures)}/{total} live checks passed"
          + ("" if not failures else f", FAILED: {', '.join(failures)}"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
