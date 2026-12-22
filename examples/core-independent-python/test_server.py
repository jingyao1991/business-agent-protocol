#!/usr/bin/env python3
"""Self-tests: canonical/signature vectors + full lifecycle + adversarial."""
import copy
import hashlib
import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server as srv

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")

def req(port, method, path, body=None, headers=None, raw=None):
    data = raw if raw is not None else (
        json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                               method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read()), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read()), e.headers

class Vectors(unittest.TestCase):
    def test_canonical_vectors(self):
        data = json.load(open(os.path.join(
            ROOT, "conformance/vectors/canonical.json")))
        for case in data["cases"]:
            with self.subTest(case=case["name"]):
                if "input_json" in case:
                    try:
                        # Raw wire text: duplicate keys reject at
                        # parse, before canonicalize.
                        value = srv.parse_json_strict(case["input_json"])
                    except Exception:
                        self.assertTrue(case.get("error")); continue
                else:
                    value = case["input"]
                if case.get("error"):
                    with self.assertRaises(srv.CanonicalError):
                        srv.canonicalize(value)
                else:
                    canon = srv.canonicalize(value)
                    self.assertEqual(canon, case["canonical"])
                    self.assertEqual(
                        hashlib.sha256(canon.encode()).hexdigest(),
                        case["sha256"])

    def test_spec_hash_vector(self):
        frag = {"quote_id": "11111111-1111-4111-8111-111111111111",
                "capability_id": "appointment.reserve", "status": "quoted",
                "price": {"amount_minor": 4500, "currency": "USD"},
                "parameters": {"party_size": 1, "service_id": "haircut",
                               "starts_at": "2030-01-01T10:00:00.000Z"},
                "expires_at": "2030-01-01T10:05:00.000Z"}
        self.assertEqual(srv.sha256_hex(frag),
            "0e1e89e485cab9c2e2312054c4b6a3c20e9ae8f48a512c754cdeb3f6249047d8")

    def test_ed25519_signature_vectors(self):
        data = json.load(open(os.path.join(
            ROOT, "conformance/vectors/signatures.json")))
        checked = 0
        for case in data["cases"]:
            if case["signing_key"]["algorithm"] != "Ed25519":
                continue
            checked += 1
            doc = case["document"]
            body = {k: v for k, v in doc.items() if k != "signature"}
            try:
                pub = srv.b64u_decode_strict(
                    case["signing_key"]["public_key"], 32)
                sig = srv.b64u_decode_strict(doc["signature"]["value"], 64)
                ok = doc["signature"]["algorithm"] == "Ed25519" and \
                    srv.ed25519_verify(pub, srv.canonicalize(body).encode(), sig)
            except Exception:
                ok = False
            self.assertEqual(ok, case["valid"], case["name"])
        self.assertGreaterEqual(checked, 4)

    def test_ed25519_roundtrip(self):
        seed = bytes(range(32))
        pub = srv.ed25519_publickey(seed)
        sig = srv.ed25519_sign(seed, b"hello")
        self.assertTrue(srv.ed25519_verify(pub, b"hello", sig))
        self.assertFalse(srv.ed25519_verify(pub, b"hellp", sig))

class Lifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = srv.serve(0, seed=b"\x01" * 32)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.agent_seed = b"\x02" * 32
        cls.agent_pub = srv.ed25519_publickey(cls.agent_seed)

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def quote(self):
        st, q, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/quote",
                       {"capability_id": srv.CAP_ID,
                        "parameters": {"item_id": "sandbox-slot", "quantity": 1}})
        self.assertEqual(st, 200, q)
        return q

    def approval(self, q, **over):
        now = datetime.now(timezone.utc)
        a = {
            "approval_id": str(uuid.uuid4()), "quote_id": q["quote_id"],
            "capability_id": q["capability_id"], "business": q["business"],
            "commitment_hash": q["commitment_hash"],
            "approver": {"type": "user", "pseudonymous_id": "user-1",
                         "platform": "test-agent"},
            "approved_at": srv.fmt(now),
            "expires_at": q["expires_at"], "single_use": True,
            "nonce": uuid.uuid4().hex,
            "scope": {"max_amount": q["payment"]["amount_cap"],
                      "data_fields_consented": ["user.pseudonymous_id"]},
            "approval_method": "explicit_confirmation",
            "payment_authorization": {
                "authorization_id": "auth-" + uuid.uuid4().hex,
                "method": "card_wallet", "token_reference": "tok_test_123",
                "amount_cap": q["payment"]["amount_cap"],
                "commitment_hash": q["commitment_hash"],
                "status": "authorized", "purpose": "full_payment",
                "valid_until": q["expires_at"]},
            "protocol_version": "0.1",
            "extensions": {srv.REF_EXT: {"agent_signing_key": {
                "key_id": "agent-1", "algorithm": "Ed25519",
                "public_key": srv.b64u(self.agent_pub), "status": "active"}}},
        }
        a.update(over)
        body = {k: v for k, v in a.items() if k != "signature"}
        a["signature"] = {"algorithm": "Ed25519", "key_id": "agent-1",
                          "value": srv.b64u(srv.ed25519_sign(
                              self.agent_seed,
                              srv.canonicalize(body).encode())),
                          "signed_at": srv.fmt(now)}
        return a

    def test_discovery_and_capabilities(self):
        st, d, h = req(self.port, "GET", "/.well-known/merchant-agent-protocol.json")
        self.assertEqual(st, 200)
        self.assertEqual(h.get("Merchant-Agent-Protocol-Protocol-Version"), "0.1")
        pub = srv.b64u_decode_strict(d["signing_keys"][0]["public_key"], 32)
        body = {k: v for k, v in d.items() if k != "signature"}
        self.assertTrue(srv.ed25519_verify(
            pub, srv.canonicalize(body).encode(),
            srv.b64u_decode_strict(d["signature"]["value"], 64)))
        st, caps, _ = req(self.port, "GET", "/merchant-agent-protocol/capabilities")
        cap = caps["capabilities"][0]
        self.assertEqual(cap["capability_hash"],
                         d["capabilities"][0]["capability_hash"])
        self.assertEqual(cap["capability_hash"]["value"],
                         srv.sha256_hex(srv.capability_projection(cap)))

    def test_full_lifecycle_and_idempotency(self):
        q = self.quote()
        # commitment hash + signature verify
        frag = {k: v for k, v in q.items()
                if k not in ("signature", "commitment_hash")}
        self.assertEqual(srv.sha256_hex(frag), q["commitment_hash"]["value"])
        a = self.approval(q)
        st, rec, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/approve", a)
        self.assertEqual(st, 200, rec)
        self.assertEqual(rec["signature"], a["signature"])  # intact
        st, r1, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/execute",
                        {"quote_id": q["quote_id"],
                         "approval_id": a["approval_id"],
                         "idempotency_key": "key-1-" + uuid.uuid4().hex})
        self.assertEqual(st, 200, r1)
        self.assertEqual(r1["status"], "completed")
        self.assertEqual(r1["amount_charged"], q["price"])
        # same key+payload -> same receipt; different payload -> 409
        key = r1["idempotency_key"]
        st, r2, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/execute",
                        {"quote_id": q["quote_id"],
                         "approval_id": a["approval_id"],
                         "idempotency_key": key})
        self.assertEqual(r2["receipt_id"], r1["receipt_id"])
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/execute",
                       {"quote_id": q["quote_id"],
                        "approval_id": str(uuid.uuid4()),
                        "idempotency_key": key})
        self.assertEqual((st, e["code"]),
                         (409, "merchant-agent-protocol.validation.idempotency_key_reuse"))
        # consumed approval, fresh key -> replay refusal
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/execute",
                       {"quote_id": q["quote_id"],
                        "approval_id": a["approval_id"],
                        "idempotency_key": "fresh-" + uuid.uuid4().hex})
        self.assertEqual(e["code"], "merchant-agent-protocol.consent.approval_replay")
        # receipt read
        st, r3, h = req(self.port, "GET",
                        f"/merchant-agent-protocol/actions/receipts/{r1['receipt_id']}")
        self.assertEqual(st, 200)
        self.assertIn("no-store", h.get("Cache-Control"))

    def test_adversarial(self):
        q = self.quote()
        # wrong hash (properly signed) -> consent mismatch, quote not burned
        bad = self.approval(q, commitment_hash={
            "algorithm": "sha-256", "value": "0" * 64})
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/approve", bad)
        self.assertEqual(e["code"], "merchant-agent-protocol.consent.commitment_hash_mismatch")
        # cap mismatch
        a = self.approval(q)
        a["scope"] = {"max_amount": {"amount_minor": 1, "currency": "USD"},
                      "data_fields_consented": ["user.pseudonymous_id"]}
        a = self.approval(q, scope=a["scope"])
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/approve", a)
        self.assertEqual(e["code"], "merchant-agent-protocol.consent.cap_mismatch")
        # unknown critical field
        a = self.approval(q, surprise=1)
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/approve", a)
        self.assertEqual(e["code"], "merchant-agent-protocol.validation.unknown_critical_field")
        # tampered signature
        a = self.approval(q)
        a["nonce"] = uuid.uuid4().hex  # mutate after signing
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/approve", a)
        self.assertEqual(e["code"], "merchant-agent-protocol.consent.invalid_signature")
        # valid approval, then second distinct approval refused
        a = self.approval(q)
        st, _, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/approve", a)
        self.assertEqual(st, 200)
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/approve",
                       self.approval(q))
        self.assertEqual(e["code"], "merchant-agent-protocol.consent.approval_already_recorded")
        # replay exact approval
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/approve", a)
        self.assertEqual(e["code"], "merchant-agent-protocol.consent.approval_replay")

    def test_transport_floor(self):
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/quote", raw=b"{nope")
        self.assertEqual((st, e["code"]), (400, "merchant-agent-protocol.validation.malformed_json"))
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/quote",
                       raw=b'{"capability_id":"x","parameters":'
                           b'{"quantity":1,"quantity":2}}')
        self.assertEqual((st, e["code"]),
                         (400, "merchant-agent-protocol.validation.duplicate_keys"))
        self.assertEqual(e["category"], "validation")
        self.assertFalse(e["retryable"])
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/quote",
                       {"capability_id": "nope.nope", "parameters": {}})
        self.assertEqual(e["code"], "merchant-agent-protocol.validation.unknown_capability")
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/quote",
                       {"capability_id": srv.CAP_ID,
                        "parameters": {"item_id": "x", "bogus": 1}})
        self.assertEqual(e["code"], "merchant-agent-protocol.validation.invalid_parameters")
        self.assertTrue(e["field_errors"])
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/quote",
                       {"capability_id": srv.CAP_ID,
                        "parameters": {"item_id": "x", "quantity": 1.5}})
        self.assertEqual(e["code"], "merchant-agent-protocol.validation.non_canonical_number")
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/execute",
                       {"quote_id": str(uuid.uuid4()),
                        "approval_id": str(uuid.uuid4())})
        self.assertEqual(e["code"], "merchant-agent-protocol.validation.missing_idempotency_key")
        st, e, _ = req(self.port, "GET", "/nope")
        self.assertEqual((st, e["code"]), (404, "merchant-agent-protocol.validation.unknown_route"))
        st, e, _ = req(self.port, "GET",
                       f"/merchant-agent-protocol/actions/receipts/{uuid.uuid4()}")
        self.assertEqual(e["code"], "merchant-agent-protocol.validation.unknown_receipt")
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/quote",
                       {"capability_id": srv.CAP_ID,
                        "parameters": {"item_id": "x"}},
                       headers={"Origin": "https://evil.example.com"})
        self.assertEqual(e["code"], "merchant-agent-protocol.policy.cross_origin_forbidden")
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/quote",
                       {"capability_id": srv.CAP_ID,
                        "parameters": {"item_id": "x"}},
                       headers={"Merchant-Agent-Protocol-Extensions": "com.example.thing;required"})
        self.assertEqual(e["code"], "merchant-agent-protocol.validation.unsupported_extension")
        st, e, _ = req(self.port, "POST", "/merchant-agent-protocol/actions/quote",
                       raw=b'{"capability_id":"x","parameters":{},"pad":"'
                           + b"a" * (300 * 1024) + b'"}')
        self.assertEqual((st, e["code"]),
                         (413, "merchant-agent-protocol.validation.request_too_large"))

if __name__ == "__main__":
    unittest.main(verbosity=2)
