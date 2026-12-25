#!/usr/bin/env python3
"""SDK tests: canonicalization vector, Ed25519, and full lifecycle.

The lifecycle test starts the TypeScript reference server
(reference/typescript/src/server.ts) as a subprocess on a free port
and drives discover -> capabilities -> quote -> approve -> execute ->
receipt -> status -> cancel through MerchantAgentProtocolClient, asserting signature
and commitment_hash verification at each step.

Run directly (no pytest or install needed):

    python3 sdk/python/tests/test_sdk.py

Also collectable by pytest if available. Exit 0 = all pass.
"""

import http.server
import json
import os
import random
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = SDK_ROOT.parent.parent
sys.path.insert(0, str(SDK_ROOT / "src"))

from merchant_agent_protocol import (  # noqa: E402
    MerchantAgentProtocolClient,
    MerchantAgentProtocolVerificationError,
    MerchantAgentProtocolVersionError,
    negotiate_protocol_version,
    DuplicateKeyError,
    parse_json_strict,
    Ed25519KeyPair,
    canonical_json,
    commitment_hash,
    ed25519_sign,
    ed25519_verify,
    is_key_usable_for_document,
    key_policy_violation,
    payment_purpose_for_quote,
    quote_terms_violation,
    approval_preview,
    format_money,
    simulated_payment_authorization,
    build_grant_request,
    build_subscription_request,
    sign_document,
    verify_document,
    verify_with_signing_key,
)
from merchant_agent_protocol.ed25519 import _pure_sign, _pure_verify  # noqa: E402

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


def test_signature_vectors():
    # conformance/vectors/signatures.json: Ed25519/ES256/RS256 valid +
    # tampered/mislabelled/padded/wrong-curve/weak-key/PSS cases.
    # Python signs Ed25519 only; ES256/RS256 are verify-only (signing.py).
    path = REPO_ROOT / "conformance" / "vectors" / "signatures.json"
    cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
    check("signature vectors cover ES256 and RS256 valid cases",
          {"valid-ES256", "valid-RS256"} <= {c["name"] for c in cases})
    for case in cases:
        check(f"signature vector {case['name']}",
              verify_with_signing_key(case["document"], case["signing_key"]) == case["valid"])


def test_canonical_vectors():
    # conformance/vectors/canonical.json, Python side (runner checks all).
    path = REPO_ROOT / "conformance" / "vectors" / "canonical.json"
    cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
    check("canonical vectors carry >= 50 cases", len(cases) >= 50)
    for case in cases:
        try:
            # Raw wire text: duplicate keys reject at parse.
            value = parse_json_strict(case["input_json"]) if "input_json" in case else case["input"]
            result = canonical_json(value)
        except Exception:
            result = None
        check(f"canonical vector {case['name']}",
              result is None if case.get("error") else result == case["canonical"])


def test_strict_json():
    # Duplicate keys reject at any depth, before canonicalization
    # (KNOWN-ISSUES #9); malformed JSON keeps the json.loads error.
    check("parse_json_strict parses duplicate-free JSON",
          parse_json_strict('{"a":[{"b":1},{"b":2}],"c":"{\\"a\\":1}"}')
          == {"a": [{"b": 1}, {"b": 2}], "c": '{"a":1}'})
    for text in ('{"a":1,"a":2}', '{"a":{"b":1,"b":2}}',
                 '[{"x":1,"x":2}]', '{"a":1,"\\u0061":2}'):
        try:
            parse_json_strict(text)
            caught = None
        except DuplicateKeyError as err:
            caught = err
        check(f"parse_json_strict rejects duplicates: {text}",
              caught is not None
              and caught.code == "merchant-agent-protocol.validation.duplicate_keys")
    try:
        parse_json_strict('{"a":1,"a":}')
        malformed = None
    except DuplicateKeyError:
        malformed = "duplicate"
    except ValueError:
        malformed = "malformed"
    check("parse_json_strict keeps malformed JSON malformed (malformed wins)",
          malformed == "malformed")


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


def test_endpoint_containment():
    """Endpoint-origin containment, https policy, auth/redirect safety."""
    biz_key = Ed25519KeyPair.generate()

    def discovery_with(capabilities, actions):
        return sign_document(
            {
                "merchant_agent_protocol_version": "0.1",
                "protocol_versions": ["0.1"],
                "business": {"legal_name": "Containment Test LLC", "domain": "shop.example"},
                "signing_keys": [biz_key.signing_key("biz-containment-1")],
                "endpoints": {"capabilities": capabilities, "actions": actions},
                "supported_action_types": ["order"],
                "conformance_level": "L4",
                "policies": {},
                "human_fallback": {"url": "https://shop.example/book"},
                "updated_at": "2026-06-01T00:00:00Z",
            },
            biz_key,
            "biz-containment-1",
        )

    def client_with(doc, base="https://shop.example"):
        client = MerchantAgentProtocolClient(base, headers={"Authorization": "Bearer secret-token"})
        calls = []

        def fake_request(method, url, body=None):
            calls.append(url)
            if "/.well-known/" in url:
                return doc
            return {"capabilities": [{"capability_id": "product.order"}]}

        client._request = fake_request
        return client, calls

    def raises_verification(fn):
        try:
            fn()
        except MerchantAgentProtocolVerificationError:
            return True
        return False

    # Base URL policy: https for non-loopback, no embedded credentials.
    check("http non-loopback base_url is refused (https required)",
          raises_verification(lambda: MerchantAgentProtocolClient("http://shop.example")))
    check("credentialed base_url is refused",
          raises_verification(lambda: MerchantAgentProtocolClient("https://user:pass@shop.example")))
    check("http loopback base_url is accepted for development",
          MerchantAgentProtocolClient("http://127.0.0.1:8787").base_url == "http://127.0.0.1:8787")

    # Cross-origin / downgrade discovery endpoints: refused at discover(),
    # and only the discovery URL on the base origin was ever requested.
    for label, caps in [
        ("cross-origin", "https://evil.example/merchant-agent-protocol/capabilities"),
        ("subdomain", "https://api.shop.example/merchant-agent-protocol/capabilities"),
        ("other-port", "https://shop.example:8443/merchant-agent-protocol/capabilities"),
        ("http downgrade", "http://shop.example/merchant-agent-protocol/capabilities"),
        ("credentialed", "https://user:pass@shop.example/merchant-agent-protocol/capabilities"),
    ]:
        client, calls = client_with(
            discovery_with(caps, "https://shop.example/merchant-agent-protocol/actions")
        )
        check(f"{label} discovery endpoint is refused at discover()",
              raises_verification(client.discover))
        check(f"{label}: only the base origin was requested",
              len(calls) == 1 and calls[0].startswith("https://shop.example/"))

    # Same-origin https endpoints (absolute + relative) work.
    client, calls = client_with(
        discovery_with("/merchant-agent-protocol/capabilities", "https://shop.example/merchant-agent-protocol/actions")
    )
    caps = client.capabilities()
    check("same-origin/relative endpoints are accepted",
          caps and caps[0]["capability_id"] == "product.order")
    check("same-origin requests stay on the base origin",
          all(u.startswith("https://shop.example/") for u in calls))

    # Loopback dev exception: canonical public-host endpoints are rewritten
    # onto the loopback base (same host/port); the named host is never hit.
    client, calls = client_with(
        discovery_with(
            "https://shop.example/merchant-agent-protocol/capabilities?x=1",
            "https://evil.example/merchant-agent-protocol/actions",
        ),
        base="http://127.0.0.1:9999",
    )
    client.capabilities()
    check("loopback base rewrites canonical endpoint onto base origin",
          calls[1] == "http://127.0.0.1:9999/merchant-agent-protocol/capabilities?x=1")
    check("loopback rewrite never contacts the named public/evil host",
          all(u.startswith("http://127.0.0.1:9999/") for u in calls))

    # Transport guard: a direct cross-origin request (with an Authorization
    # header configured) is refused before any network I/O.
    client = MerchantAgentProtocolClient(
        "https://shop.example", headers={"Authorization": "Bearer secret-token"}
    )
    check("cross-origin request is refused before sending auth",
          raises_verification(
              lambda: client._request("GET", "https://evil.example/merchant-agent-protocol/actions")
          ))

    # Redirects are refused, not followed with auth to another origin.
    evil_hits = []

    class EvilHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            evil_hits.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    evil = http.server.ThreadingHTTPServer(("127.0.0.1", 0), EvilHandler)
    evil_port = evil.server_address[1]

    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{evil_port}/evil")
            self.end_headers()

        def log_message(self, *args):
            pass

    redirector = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    for server in (evil, redirector):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        client = MerchantAgentProtocolClient(
            f"http://127.0.0.1:{redirector.server_address[1]}",
            headers={"Authorization": "Bearer secret-token"},
        )
        check("redirect to another origin is refused",
              raises_verification(
                  lambda: client._request(
                      "GET",
                      f"http://127.0.0.1:{redirector.server_address[1]}/.well-known/merchant-agent-protocol.json",
                  )
              ))
        check("redirect target never received the Authorization header",
              evil_hits == [])
    finally:
        evil.shutdown()
        redirector.shutdown()


def test_version_negotiation():
    """Cycle 21: negotiate from signed discovery, send the version
    header, never silently downgrade (parity with the TS SDK)."""
    check("negotiate: business [0.2, 0.1] + client [0.1] selects 0.1",
          negotiate_protocol_version(["0.2", "0.1"]) == "0.1")
    check("negotiate: highest mutual version wins, compared numerically",
          negotiate_protocol_version(["0.9", "0.10", "0.2"], ["0.9", "0.10"]) == "0.10")
    check("negotiate: business preference does not force an unsupported version",
          negotiate_protocol_version(
              {"protocol_versions": ["0.2", "0.1"],
               "merchant_agent_protocol_version": "0.2"}) == "0.1")

    def version_error(fn):
        try:
            fn()
        except MerchantAgentProtocolVersionError as err:
            return err
        return None

    err = version_error(lambda: negotiate_protocol_version(["0.2"]))
    check("negotiate: no mutual version is a clear unsupported_version error",
          err is not None
          and err.code == "merchant-agent-protocol.validation.unsupported_version"
          and err.business_versions == ["0.2"]
          and err.supported_versions == ["0.1"]
          and "human fallback" in str(err))
    check("negotiate: empty protocol_versions is refused, not guessed",
          version_error(lambda: negotiate_protocol_version([])) is not None)
    check("negotiate: duplicated protocol_versions is refused",
          version_error(lambda: negotiate_protocol_version(["0.1", "0.1"])) is not None)
    check("negotiate: preferred version outside protocol_versions is refused",
          version_error(lambda: negotiate_protocol_version(
              {"protocol_versions": ["0.1"],
               "merchant_agent_protocol_version": "0.2"})) is not None)
    check("negotiate: empty supported_protocol_versions is refused at construction",
          version_error(lambda: MerchantAgentProtocolClient(
              "https://shop.example", supported_protocol_versions=[])) is not None)

    biz_key = Ed25519KeyPair.generate()

    def discovery_with(versions, preferred, port):
        return sign_document(
            {
                "merchant_agent_protocol_version": preferred,
                "protocol_versions": versions,
                "business": {"legal_name": "Version Test LLC", "domain": "shop.example"},
                "signing_keys": [biz_key.signing_key("biz-version-1")],
                "endpoints": {
                    "capabilities": f"http://127.0.0.1:{port}/merchant-agent-protocol/capabilities",
                    "actions": f"http://127.0.0.1:{port}/merchant-agent-protocol/actions",
                },
                "supported_action_types": ["order"],
                "conformance_level": "L4",
                "policies": {},
                "human_fallback": {"url": "https://shop.example/book"},
                "updated_at": "2026-06-01T00:00:00Z",
            },
            biz_key,
            "biz-version-1",
        )

    def serve(doc_holder, calls, echo=None):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append((self.path,
                              self.headers.get("Merchant-Agent-Protocol-Protocol-Version")))
                body = (doc_holder[0] if "/.well-known/" in self.path
                        else {"capabilities": [{"capability_id": "product.order"}]})
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                if echo:
                    self.send_header("Merchant-Agent-Protocol-Protocol-Version", echo)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    # Mutual version: discovery fetch carries no version header; later
    # requests carry the negotiated one; a caller header cannot override.
    calls, holder = [], [None]
    server = serve(holder, calls)
    try:
        port = server.server_address[1]
        holder[0] = discovery_with(["0.2", "0.1"], "0.2", port)
        client = MerchantAgentProtocolClient(
            f"http://127.0.0.1:{port}",
            headers={"Merchant-Agent-Protocol-Protocol-Version": "0.2"})
        check("negotiate: nothing negotiated before discover()",
              client.negotiated_protocol_version is None)
        client.capabilities()
        check("negotiate: highest mutual version recorded on the client",
              client.negotiated_protocol_version == "0.1")
        check("negotiate: discovery fetch sends no version header",
              calls[0][1] is None)
        check("negotiate: post-discovery requests send the negotiated header",
              calls[1][1] == "0.1")
    finally:
        server.shutdown()

    # No mutual version: discover() refuses, no further request is sent.
    calls, holder = [], [None]
    server = serve(holder, calls)
    try:
        port = server.server_address[1]
        holder[0] = discovery_with(["0.2"], "0.2", port)
        client = MerchantAgentProtocolClient(f"http://127.0.0.1:{port}")
        check("negotiate: 0.2-only business is refused with a version error",
              version_error(client.capabilities) is not None)
        check("negotiate: 0.2-only business — only discovery was fetched",
              len(calls) == 1 and client.negotiated_protocol_version is None)
    finally:
        server.shutdown()

    # Response echo mismatch: refuse the document.
    calls, holder = [], [None]
    server = serve(holder, calls, echo="0.2")
    try:
        port = server.server_address[1]
        holder[0] = discovery_with(["0.1"], "0.1", port)
        client = MerchantAgentProtocolClient(f"http://127.0.0.1:{port}")
        check("negotiate: response version header differing from negotiated is refused",
              version_error(client.capabilities) is not None)
    finally:
        server.shutdown()


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_quote_terms():
    # Cycle-2 quote terms: canonical cap, silent commitment, unknown fields.
    def quote_like(**over):
        quote = {
            "quote_id": "11111111-1111-4111-8111-111111111111",
            "capability_id": "product.order",
            "business": {"domain": "shop.example", "legal_name": "Shop LLC"},
            "status": "quoted",
            "issued_at": "2026-06-01T00:00:00.000Z",
            "expires_at": "2026-06-01T00:15:00.000Z",
            "parameters": {"payment_plan": "full"},
            "price": {"amount_minor": 4500, "currency": "USD"},
            "line_items": [{"description": "Item", "quantity": 1, "amount": {"amount_minor": 4500, "currency": "USD"}}],
            "commitment_hash": {"algorithm": "sha-256", "value": "0" * 64},
            "terms": {"summary": "s", "cancellation_policy": "c"},
            "data_required": [],
            "payment": {
                "required": True, "methods": ["card_wallet"],
                "amount_cap": {"amount_minor": 4500, "currency": "USD"},
                "timing": "on_execute",
            },
            "approval_requirement": "user_approval",
            "signature": {"algorithm": "Ed25519", "key_id": "k", "value": "v",
                          "signed_at": "2026-06-01T00:00:00.000Z"},
        }
        quote.update(over)
        return quote

    check("quote terms: well-formed quote passes",
          quote_terms_violation(quote_like()) is None)
    check("quote terms: approval_requirement none with price/cap/payment refused",
          quote_terms_violation(quote_like(approval_requirement="none")) is not None)
    check("quote terms: approval_requirement none on free quote passes",
          quote_terms_violation(quote_like(
              approval_requirement="none",
              price={"amount_minor": 0, "currency": "USD"},
              line_items=[{"description": "Free", "quantity": 1,
                           "amount": {"amount_minor": 0, "currency": "USD"}}],
              payment={"required": False, "methods": ["none"],
                       "amount_cap": {"amount_minor": 0, "currency": "USD"},
                       "timing": "on_execute"})) is None)
    check("quote terms: cap below price refused",
          quote_terms_violation(quote_like(payment={
              "required": True, "methods": ["card"],
              "amount_cap": {"amount_minor": 4499, "currency": "USD"},
              "timing": "on_execute"})) is not None)
    check("quote terms: cap currency mismatch refused",
          quote_terms_violation(quote_like(payment={
              "required": True, "methods": ["card"],
              "amount_cap": {"amount_minor": 4500, "currency": "EUR"},
              "timing": "on_execute"})) is not None)
    check("quote terms: unknown critical quote field refused",
          quote_terms_violation(quote_like(
              surprise_fee={"amount_minor": 1, "currency": "USD"})) is not None)
    check("quote terms: unknown critical payment field refused",
          quote_terms_violation(quote_like(payment={
              "required": True, "methods": ["card"],
              "amount_cap": {"amount_minor": 4500, "currency": "USD"},
              "timing": "on_execute", "auto_renew": True})) is not None)
    check("quote terms: unknown critical price field refused",
          quote_terms_violation(quote_like(
              price={"amount_minor": 4500, "currency": "USD", "plus_tax": True}))
          is not None)
    check("payment purpose: payment_plan deposit -> deposit",
          payment_purpose_for_quote(
              quote_like(parameters={"payment_plan": "deposit"})) == "deposit")
    check("payment purpose: deposit_then_balance -> deposit",
          payment_purpose_for_quote(quote_like(payment={
              "required": True, "methods": ["card"],
              "amount_cap": {"amount_minor": 4500, "currency": "USD"},
              "timing": "deposit_then_balance"})) == "deposit")
    check("payment purpose: default full_payment",
          payment_purpose_for_quote(quote_like()) == "full_payment")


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

        client = MerchantAgentProtocolClient(base)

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
            .get("io.github.jingyao1991.merchant-agent-protocol.reference", {})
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
        except MerchantAgentProtocolVerificationError:
            check("approve refuses mismatched explicit commitment_hash", True)

        # Caps other than the canonical quote cap are refused locally.
        over_cap = {
            "amount_minor": quote["payment"]["amount_cap"]["amount_minor"] + 1,
            "currency": quote["payment"]["amount_cap"]["currency"],
        }
        for label, kwargs in (
            ("scope cap above quote cap",
             {"scope": {"max_amount": over_cap,
                        "data_fields_consented": ["user.pseudonymous_id"]}}),
            ("payment cap above quote cap",
             {"payment_authorization": {
                 "authorization_id": f"auth_{uuid.uuid4()}",
                 "method": "card_wallet", "token_reference": "tok_test_only",
                 "amount_cap": over_cap}}),
        ):
            try:
                client.approve(quote, commitment_hash=quote["commitment_hash"], **kwargs)
                check(f"approve refuses {label}", False)
            except MerchantAgentProtocolVerificationError:
                check(f"approve refuses {label}", True)

        # Explicit empty consent must not be widened to the required
        # set (cycle-14): the business refuses under-consent instead of
        # the SDK silently consenting on the user's behalf.
        if any(d.get("required") for d in quote.get("data_required") or []):
            try:
                client.approve(quote, commitment_hash=quote["commitment_hash"],
                               data_fields_consented=[])
                check("explicit data_fields_consented=[] is not widened", False)
            except Exception:
                check("explicit data_fields_consented=[] is not widened", True)

        approval = client.approve(
            quote,
            commitment_hash=quote["commitment_hash"],  # explicit, as shown to user
            purpose="Reserve appointment",
            payment_authorization={
                "authorization_id": f"auth_{uuid.uuid4()}",
                "method": "card_wallet",
                "provider": "python-sdk-test-wallet",
                "token_reference": "tok_test_python_sdk_only",
            },
        )
        check("approval recorded, bound to commitment hash, signature intact",
              approval["commitment_hash"] == quote["commitment_hash"]
              and verify_document(approval, client.keypair.public_key_b64url))
        check("approve default consent = quote's required data fields",
              approval["scope"]["data_fields_consented"] == [
                  d["field"] for d in quote.get("data_required", []) if d.get("required")])
        pay = approval.get("payment_authorization") or {}
        check("approval business + payment binding filled, caps equal quote cap",
              approval.get("business") == quote["business"]
              and approval["scope"]["max_amount"] == quote["payment"]["amount_cap"]
              and pay.get("amount_cap") == quote["payment"]["amount_cap"]
              and pay.get("quote_id") == quote["quote_id"]
              and pay.get("business") == quote["business"]
              and pay.get("payer") == {
                  "pseudonymous_id": client.pseudonymous_id,
                  "platform": client.platform}
              and pay.get("purpose") == "full_payment"
              and pay.get("valid_until") == quote["expires_at"])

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
    test_signature_vectors()
    test_canonical_vectors()
    test_strict_json()
    test_key_policy()
    test_endpoint_containment()
    test_version_negotiation()
    test_quote_terms()
    # Cycle-6 ergonomics helpers (parity with TypeScript SDK).
    check("format_money USD", format_money({"amount_minor": 4500, "currency": "USD"}) == "USD 45.00")
    check("format_money zero-decimal", format_money({"amount_minor": 4500, "currency": "JPY"}) == "JPY 4500")
    _q = {"capability_id": "appointment.reserve",
          "business": {"domain": "n.example", "legal_name": "Northwind"},
          "price": {"amount_minor": 4500, "currency": "USD"},
          "payment": {"amount_cap": {"amount_minor": 4500, "currency": "USD"}},
          "terms": {"summary": "Haircut", "cancellation_policy": "Free until 2h"},
          "expires_at": "2030-01-01T10:05:00.000Z", "approval_requirement": "user_approval",
          "data_required": [{"field": "user.pseudonymous_id"}],
          "commitment_hash": {"algorithm": "sha-256", "value": "a" * 64}}
    _p = approval_preview(_q)
    check("approval_preview price/cap/hash", _p["price"] == "USD 45.00" and _p["commitment_hash"]["value"] == "a" * 64 and "USD 45.00" in _p["text"])
    # Cycle 21: sub/grant builders stamp signed requested_at + nonce.
    _kp = Ed25519KeyPair.generate()
    _sub = build_subscription_request(
        {"endpoint": "https://agent.example/events", "event_types": ["receipt.*"],
         "subscriber": {"pseudonymous_id": "u1", "platform": "test"}}, _kp, "k1")
    check("build_subscription_request stamps fresh signed requested_at",
          abs((datetime.now(timezone.utc) - datetime.fromisoformat(
              _sub["requested_at"].replace("Z", "+00:00"))).total_seconds()) < 60
          and verify_document(_sub, _kp.public_key_b64url))
    check("rewriting requested_at breaks subscription signature",
          not verify_document({**_sub, "requested_at": "2020-01-01T00:00:00Z"},
                              _kp.public_key_b64url))
    _grant = build_grant_request(
        {"grantor": {"pseudonymous_id": "u1", "platform": "test"},
         "business": {"domain": "shop.example"}, "scopes": ["events.read"],
         "purpose": "test",
         "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()},
        _kp, "k1")
    check("build_grant_request stamps fresh signed requested_at + consent",
          _grant["requested_at"] == _grant["consent"]["consented_at"]
          and verify_document(_grant, _kp.public_key_b64url))
    check("simulated_payment_authorization clearly simulated",
          simulated_payment_authorization()["token_reference"] == "tok_test_simulated_only")
    test_lifecycle_against_reference_server()
    passed = sum(1 for _name, ok in CHECKS if ok)
    print(f"\n{passed}/{len(CHECKS)} checks passed — Python SDK lifecycle green.")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
