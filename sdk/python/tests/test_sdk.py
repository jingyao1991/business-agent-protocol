#!/usr/bin/env python3
"""SDK tests: canonicalization vector, Ed25519, and full lifecycle.

The lifecycle test starts the TypeScript reference server
(reference/typescript/src/server.ts) as a subprocess on a free port
and drives discover -> capabilities -> quote -> approve -> execute ->
receipt -> status -> cancel through BapClient, asserting signature
and commitment_hash verification at each step.

Run directly (no pytest or install needed):

    python3 sdk/python/tests/test_sdk.py

Also collectable by pytest if available. Exit 0 = all pass.
"""

import os
import random
import socket
import subprocess
import sys
import time
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = SDK_ROOT.parent.parent
sys.path.insert(0, str(SDK_ROOT / "src"))

from business_agent_protocol import (  # noqa: E402
    BapClient,
    BapVerificationError,
    Ed25519KeyPair,
    canonical_json,
    commitment_hash,
    ed25519_sign,
    ed25519_verify,
    is_key_usable_for_document,
    key_policy_violation,
    sign_document,
    verify_document,
)
from business_agent_protocol.ed25519 import _pure_sign, _pure_verify  # noqa: E402

CHECKS = []


def check(name, condition):
    CHECKS.append((name, bool(condition)))
    print(f"{'PASS' if condition else 'FAIL'}  {name}")
    if not condition:
        raise AssertionError(name)


def test_canonicalization_vector():
    # spec/CANONICALIZATION.md sections 1 and 3.
    vector = {
        "quote_id": "11111111-1111-4111-8111-111111111111",
        "capability_id": "appointment.reserve",
        "status": "quoted",
        "price": {"amount_minor": 4500, "currency": "USD"},
        "parameters": {
            "party_size": 1,
            "service_id": "haircut",
            "starts_at": "2030-01-01T10:00:00.000Z",
        },
        "expires_at": "2030-01-01T10:05:00.000Z",
    }
    check(
        "canonical JSON matches spec example byte-for-byte",
        canonical_json(vector)
        == '{"capability_id":"appointment.reserve","expires_at":"2030-01-01T10:05:00.000Z",'
        '"parameters":{"party_size":1,"service_id":"haircut",'
        '"starts_at":"2030-01-01T10:00:00.000Z"},"price":{"amount_minor":4500,'
        '"currency":"USD"},"quote_id":"11111111-1111-4111-8111-111111111111",'
        '"status":"quoted"}',
    )
    check(
        "commitment_hash matches spec test vector",
        commitment_hash(vector)
        == {
            "algorithm": "sha-256",
            "value": "0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8",
        },
    )
    # signature/commitment_hash fields are excluded from the hash.
    decorated = {**vector, "signature": {"algorithm": "Ed25519"}, "commitment_hash": {"x": 1}}
    check("commitment_hash ignores signature/commitment_hash fields",
          commitment_hash(decorated) == commitment_hash(vector))
    try:
        canonical_json({"amount": 45.5})
        check("non-integer numbers rejected in canonical form", False)
    except ValueError:
        check("non-integer numbers rejected in canonical form", True)


def test_ed25519():
    # RFC 8032 section 7.1, TEST 1 (empty message).
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    public = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    keypair = Ed25519KeyPair.from_seed(seed)
    check("RFC 8032 public key derives from seed", keypair.public_key == public)
    check("RFC 8032 signature reproduced", ed25519_sign(seed, b"") == signature)
    check("RFC 8032 signature verifies", ed25519_verify(signature, b"", public))
    # Pure-Python fallback must agree even when `cryptography` is installed.
    check("pure-Python fallback reproduces RFC 8032 signature",
          _pure_sign(seed, b"") == signature)
    check("pure-Python fallback verifies RFC 8032 signature",
          _pure_verify(signature, b"", public))
    check("tampered message rejected", not ed25519_verify(signature, b"x", public))
    check("tampered signature rejected",
          not ed25519_verify(bytes([signature[0] ^ 1]) + signature[1:], b"", public))

    doc = sign_document({"quote_id": "q1", "price": {"amount_minor": 4500}}, keypair, "test-1")
    check("signed document verifies", verify_document(doc, keypair.public_key_b64url))
    tampered = {**doc, "price": {"amount_minor": 1}}
    check("tampered document rejected",
          not verify_document(tampered, keypair.public_key_b64url))


def test_key_policy():
    """Signing-key status policy, no server needed."""
    base = {
        "key_id": "biz-2026-01",
        "algorithm": "Ed25519",
        "public_key": "A" * 43,
        "status": "active",
    }
    signed_at = "2026-06-01T00:00:00Z"
    usable = lambda key, kind, at=signed_at: is_key_usable_for_document(key, at, kind)  # noqa: E731

    check("active key verifies live and archival documents",
          usable(base, "discovery") and usable(base, "quote") and usable(base, "receipt"))
    pending = {**base, "status": "pending"}
    check("pending key verifies nothing",
          not any(usable(pending, k) for k in ("discovery", "quote", "receipt", "lifecycle")))
    for status in ("retiring", "retired"):
        key = {**base, "status": status, "valid_until": signed_at}
        check(f"{status} key must not sign live discovery/quote",
              not usable(key, "discovery") and not usable(key, "quote"))
        check(f"{status} key verifies archival docs signed at valid_until",
              usable(key, "receipt") and usable(key, "lifecycle"))
        check(f"{status} key rejects archival docs signed after valid_until",
              not usable(key, "receipt", "2026-06-01T00:00:01Z"))
        check(f"{status} key without valid_until verifies archival docs",
              usable({**base, "status": status}, "receipt", "2030-01-01T00:00:00Z"))
    revoked = {
        **base,
        "status": "revoked",
        "revoked_at": "2026-06-02T00:00:00Z",
        "revocation_reason": "compromise",
    }
    check("revoked key must not sign live discovery/quote",
          not usable(revoked, "discovery") and not usable(revoked, "quote"))
    check("revoked key verifies archival docs signed before revoked_at",
          usable(revoked, "receipt") and usable(revoked, "lifecycle"))
    check("revoked key rejects archival docs signed at/after revoked_at",
          not usable(revoked, "receipt", "2026-06-02T00:00:00Z")
          and not usable(revoked, "receipt", "2026-06-03T00:00:00Z"))
    check("revoked key without revoked_at verifies nothing",
          not usable({**base, "status": "revoked"}, "receipt"))
    check("revoked key rejects archival docs with no signed_at",
          not is_key_usable_for_document(revoked, None, "receipt"))
    check("key_policy_violation explains the rejection",
          "pending" in (key_policy_violation(pending, signed_at, "quote") or ""))


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_lifecycle_against_reference_server():
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    server = subprocess.Popen(
        ["node", str(REPO_ROOT / "reference/typescript/src/server.ts")],
        env={**os.environ, "PORT": str(port)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"{base}/health", timeout=1) as res:
                    if res.status == 200:
                        break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("reference server did not start")

        client = BapClient(base)

        discovery = client.discover()  # raises unless signature verifies
        check("discovery fetched and signature verified",
              bool(discovery.get("business", {}).get("legal_name")))

        capabilities = client.capabilities()
        capability = next(
            (c for c in capabilities if c.get("action_type") == "reserve"), capabilities[0]
        )
        check("capabilities listed, typed", bool(capability.get("input_schema")))

        example = (
            capability.get("extensions", {})
            .get("org.businessagentprotocol.reference", {})
            .get("example_input", {})
        )
        starts_at = (
            datetime.now(timezone.utc) + timedelta(days=7 + random.random() * 30)
        ).isoformat().replace("+00:00", "Z")
        quote = client.quote(
            capability["capability_id"], {**example, "starts_at": starts_at}
        )  # raises unless commitment_hash recomputes and signature verifies
        check("quote issued; commitment_hash + signature verified by client",
              quote["commitment_hash"] == commitment_hash(quote))

        # Approval must refuse a hash that is not the quote's, before sending.
        try:
            client.approve(
                quote,
                commitment_hash={"algorithm": "sha-256", "value": "0" * 64},
            )
            check("approve refuses mismatched explicit commitment_hash", False)
        except BapVerificationError:
            check("approve refuses mismatched explicit commitment_hash", True)

        approval = client.approve(
            quote,
            commitment_hash=quote["commitment_hash"],  # explicit, as shown to user
            purpose="Reserve appointment",
            payment_authorization={
                "authorization_id": f"auth_{uuid.uuid4()}",
                "method": "card_wallet",
                "provider": "python-sdk-test-wallet",
                "token_reference": "tok_python_sdk_test_only",
            },
        )
        check("approval recorded, bound to commitment hash, signature intact",
              approval["commitment_hash"] == quote["commitment_hash"]
              and verify_document(approval, client.keypair.public_key_b64url))

        idempotency_key = f"exec_{uuid.uuid4()}"
        receipt = client.execute(
            quote["quote_id"], approval["approval_id"], idempotency_key=idempotency_key
        )  # raises unless receipt signature + hash verify
        check("execute issued signed receipt matching quote hash",
              receipt["commitment_hash"] == quote["commitment_hash"]
              and receipt["status"] == "completed")

        replay = client.execute(
            quote["quote_id"], approval["approval_id"], idempotency_key=idempotency_key
        )
        check("idempotent replay returns same receipt",
              replay["receipt_id"] == receipt["receipt_id"])

        fetched = client.receipt(receipt["receipt_id"])
        check("receipt retrievable and verified",
              fetched["receipt_id"] == receipt["receipt_id"])

        status = client.status(receipt["receipt_id"])  # verifies event signatures
        events = status.get("lifecycle_events") or []
        check("status completed with signed lifecycle events",
              status["status"] == "completed" and len(events) > 0)

        cancellation = client.cancel(receipt["receipt_id"])
        check("cancel issued signed cancellation receipt",
              cancellation["status"] == "cancelled")

        status = client.status(receipt["receipt_id"])
        check("status reflects cancellation", status["status"] == "cancelled")
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


def main():
    test_canonicalization_vector()
    test_ed25519()
    test_key_policy()
    test_lifecycle_against_reference_server()
    passed = sum(1 for _name, ok in CHECKS if ok)
    print(f"\n{passed}/{len(CHECKS)} checks passed — Python SDK lifecycle green.")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
