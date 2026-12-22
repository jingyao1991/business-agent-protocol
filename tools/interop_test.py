#!/usr/bin/env python3
"""Cross-implementation interop + canonicalization fuzz harness.

Drives the matrix that single-implementation tests cannot catch:

  TS SDK client      -> independent-seller server   (full lifecycle)
  Python SDK client  -> reference server            (full lifecycle)
  Python SDK client  -> independent-seller server   (full lifecycle, bonus)
  TS SDK client      -> reference server            (full lifecycle, bonus)
  MCP adapter        -> independent-seller server   (stdio JSON-RPC lifecycle)
  Registry           -> independent-seller server   (earn L4 listing + search)
  Canonicalization   -> Python SDK vs TS SDK vs reference protocol.ts
                        (deterministic fuzz: random nested objects, unicode,
                        key-order permutations, non-integer / unsafe-integer /
                        lone-surrogate rejection must agree byte-for-byte)

Every lifecycle verifies discovery/quote/receipt signatures and the
commitment_hash locally (the SDKs/adapter do this), checks idempotent
execute replay, status, and cancel. Prints a pass/fail matrix and exits
non-zero if any cell fails.

    python3 tools/interop_test.py [--seed N] [--fuzz-cases N]

Zero dependencies beyond node + the repo itself.
"""

import argparse
import hashlib
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "sdk/python/src"))

from merchant_agent_protocol import MerchantAgentProtocolClient, canonical_json, commitment_hash  # noqa: E402

RESULTS = []  # (cell, ok, detail)


def record(cell, ok, detail=""):
    RESULTS.append((cell, bool(ok), detail))
    print(f"  {'PASS' if ok else 'FAIL'}  {cell}" + (f"  ({detail})" if detail else ""))
    return ok


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(method, url, body=None, timeout=30):
    req = urllib.request.Request(
        url, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"content-type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:
            return res.status, json.loads(res.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


class Server:
    def __init__(self, argv, env=None, health="/health"):
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.proc = subprocess.Popen(
            argv, cwd=REPO,
            env={**os.environ, "PORT": str(self.port), **(env or {})},
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.time() + 20
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"server exited: {self.proc.stderr.read()[:500]}")
            try:
                with urllib.request.urlopen(self.base + health, timeout=1) as r:
                    if r.status == 200:
                        return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError(f"server did not start: {argv}")

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


# ---------------------------------------------------------------- lifecycles

SELLER_PARAMS = {
    "items": [{"sku": "speckled-mug", "quantity": 1}],
    "shipping_region": "CA", "shipping_method": "standard", "payment_plan": "full",
}


def reference_params():
    starts = (datetime.now(timezone.utc) + timedelta(days=14)).isoformat().replace("+00:00", "Z")
    return {"service_id": "haircut", "starts_at": starts, "party_size": 1}


def python_lifecycle(base, capability_id, parameters):
    client = MerchantAgentProtocolClient(base)
    discovery = client.discover()
    caps = [c["capability_id"] for c in client.capabilities()]
    assert capability_id in caps, f"{capability_id} not in {caps}"
    quote = client.quote(capability_id, parameters)
    assert quote["commitment_hash"] == commitment_hash(quote)
    approval = client.approve(
        quote, commitment_hash=quote["commitment_hash"], purpose="interop test",
        payment_authorization={
            "authorization_id": f"auth_{uuid.uuid4()}", "method": "card_wallet",
            "provider": "interop-test", "token_reference": "tok_test_interop_only",
        },
    )
    key = f"exec_{uuid.uuid4()}"
    receipt = client.execute(quote["quote_id"], approval["approval_id"], idempotency_key=key)
    replay = client.execute(quote["quote_id"], approval["approval_id"], idempotency_key=key)
    assert replay["receipt_id"] == receipt["receipt_id"], "idempotent replay diverged"
    assert client.receipt(receipt["receipt_id"])["receipt_id"] == receipt["receipt_id"]
    status = client.status(receipt["receipt_id"])
    assert status["status"] == "completed" and status.get("lifecycle_events"), status
    cancellation = client.cancel(receipt["receipt_id"])
    assert cancellation["status"] == "cancelled"
    return f"{discovery['business']['legal_name']}, receipt {receipt['receipt_id'][:8]}"


TS_DRIVER = """
import { MerchantAgentProtocolClient } from "__SDK__";
const [base, capabilityId, paramsJson] = process.argv.slice(2);
const client = new MerchantAgentProtocolClient({ baseUrl: base });
const discovery = await client.discover();
const caps = (await client.capabilities()).map((c) => c.capability_id);
if (!caps.includes(capabilityId)) throw new Error(capabilityId + " not in " + caps);
const quote = await client.quote(capabilityId, JSON.parse(paramsJson));
let refused = false;
try {
  await client.approve({ quote, commitmentHash: { algorithm: "sha-256", value: "0".repeat(64) },
    approver: { type: "user", pseudonymous_id: "user_interop", platform: "interop-test" } });
} catch { refused = true; }
if (!refused) throw new Error("wrong-hash approval was not refused");
const approval = await client.approve({
  quote, commitmentHash: quote.commitment_hash,
  approver: { type: "user", pseudonymous_id: "user_interop", platform: "interop-test" },
  purpose: "interop test",
  paymentAuthorization: { authorization_id: "auth_" + Date.now(), method: "card_wallet",
    provider: "interop-test", token_reference: "tok_test_interop_only",
    amount_cap: quote.payment.amount_cap, status: "authorized" },
});
const key = "exec_" + Date.now() + "_" + Math.random();
const receipt = await client.execute({ quoteId: quote.quote_id, approvalId: approval.approval_id,
  idempotencyKey: key, expectedCommitmentHash: quote.commitment_hash });
const replay = await client.execute({ quoteId: quote.quote_id, approvalId: approval.approval_id,
  idempotencyKey: key, expectedCommitmentHash: quote.commitment_hash });
if (replay.receipt_id !== receipt.receipt_id) throw new Error("idempotent replay diverged");
const status = await client.status(receipt.receipt_id);
if (status.status !== "completed" || !(status.lifecycle_events?.length)) throw new Error("bad status");
const cancellation = await client.cancel(receipt.receipt_id);
if (cancellation.status !== "cancelled") throw new Error("cancel failed");
console.log(JSON.stringify({ business: discovery.business.legal_name, receipt: receipt.receipt_id }));
"""


def ts_lifecycle(base, capability_id, parameters):
    with tempfile.TemporaryDirectory() as tmp:
        driver = Path(tmp) / "driver.ts"
        driver.write_text(TS_DRIVER.replace("__SDK__", str(REPO / "sdk/typescript/src/index.ts")))
        out = subprocess.run(
            ["node", str(driver), base, capability_id, json.dumps(parameters)],
            capture_output=True, text=True, timeout=60,
        )
        if out.returncode != 0:
            raise RuntimeError(out.stderr.strip()[-600:] or out.stdout.strip()[-600:])
        info = json.loads(out.stdout.strip().splitlines()[-1])
        return f"{info['business']}, receipt {info['receipt'][:8]}"


class McpClient:
    """Minimal MCP stdio JSON-RPC client (newline-delimited)."""

    def __init__(self, base):
        self.proc = subprocess.Popen(
            ["node", str(REPO / "adapters/mcp/server.mjs")],
            env={**os.environ, "MERCHANT_AGENT_PROTOCOL_BASE_URL": base},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        self.next_id = 1

    def request(self, method, params=None):
        rid = self.next_id
        self.next_id += 1
        self.proc.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("MCP adapter closed stdout")
            msg = json.loads(line)
            if msg.get("id") == rid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg["result"]

    def notify(self, method):
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self.proc.stdin.flush()

    def tool(self, name, args=None):
        result = self.request("tools/call", {"name": name, "arguments": args or {}})
        if result.get("structuredContent") is not None:
            return result["structuredContent"], result.get("isError", False)
        return json.loads(result["content"][0]["text"]), result.get("isError", False)

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def mcp_lifecycle(base):
    mcp = McpClient(base)
    try:
        mcp.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                   "clientInfo": {"name": "interop-test", "version": "0.1.0"}})
        mcp.notify("notifications/initialized")
        discovery, err = mcp.tool("merchant_agent_protocol_discover")
        assert not err and "Maren" in discovery["business"]["legal_name"], discovery
        caps, err = mcp.tool("merchant_agent_protocol_list_capabilities")
        assert not err and any(c["capability_id"] == "product.order" for c in caps["capabilities"])
        quote, err = mcp.tool("merchant_agent_protocol_quote", {"capability_id": "product.order",
                                            "parameters": SELLER_PARAMS})
        assert not err and quote["commitment_hash"] == commitment_hash(quote), quote
        # Never-auto-approve guardrails must hold against this server too.
        _, err = mcp.tool("merchant_agent_protocol_approve", {
            "quote_id": quote["quote_id"], "capability_id": "product.order",
            "commitment_hash": quote["commitment_hash"],
            "approver": {"type": "user", "pseudonymous_id": "user_interop",
                         "platform": "interop-test"},
            "scope": {"max_amount": quote["payment"]["amount_cap"],
                      "data_fields_consented": ["user.pseudonymous_id"]},
            "expires_at": quote["expires_at"],  # no user_confirmed
        })
        assert err, "approval without user_confirmed was not refused"
        approval, err = mcp.tool("merchant_agent_protocol_approve", {
            "quote_id": quote["quote_id"], "capability_id": "product.order",
            "commitment_hash": quote["commitment_hash"],
            "approver": {"type": "user", "pseudonymous_id": "user_interop",
                         "platform": "interop-test"},
            "scope": {"max_amount": quote["payment"]["amount_cap"],
                      "data_fields_consented": ["user.pseudonymous_id"],
                      "purpose": "interop test"},
            "expires_at": quote["expires_at"], "user_confirmed": True,
            "payment_authorization": {
                "authorization_id": f"auth_{uuid.uuid4()}", "method": "card_wallet",
                "provider": "interop-test", "token_reference": "tok_test_interop_only",
                "amount_cap": quote["payment"]["amount_cap"], "commitment_hash": quote["commitment_hash"],
                "status": "authorized"},
        })
        assert not err and approval["single_use"] is True, approval
        key = f"exec_{uuid.uuid4()}"
        receipt, err = mcp.tool("merchant_agent_protocol_execute", {"quote_id": quote["quote_id"],
                                                "approval_id": approval["approval_id"],
                                                "idempotency_key": key})
        assert not err and receipt["status"] == "completed", receipt
        replay, _ = mcp.tool("merchant_agent_protocol_execute", {"quote_id": quote["quote_id"],
                                             "approval_id": approval["approval_id"],
                                             "idempotency_key": key})
        assert replay["receipt_id"] == receipt["receipt_id"]
        status, _ = mcp.tool("merchant_agent_protocol_status", {"receipt_id": receipt["receipt_id"]})
        assert status["status"] == "completed" and status["lifecycle_events"]
        cancellation, err = mcp.tool("merchant_agent_protocol_cancel", {"receipt_id": receipt["receipt_id"],
                                                    "user_confirmed": True})
        assert not err and cancellation["status"] == "cancelled"
        return f"order receipt {receipt['receipt_id'][:8]} via MCP tools"
    finally:
        mcp.stop()


def registry_vs_seller(seller_base, registry_base):
    status, listing = http_json("POST", f"{registry_base}/listings",
                                {"domain": "marenandoak.example.com", "base_url": seller_base},
                                timeout=90)
    assert status == 201, f"POST /listings -> {status}: {str(listing)[:300]}"
    assert listing["level"] == "L4" and listing["status"] == "verified", listing
    assert listing["validator"]["passed"] == listing["validator"]["total"]
    status, found = http_json(
        "GET", f"{registry_base}/listings?capability=product.order")
    assert status == 200 and found["count"] == 1, found
    return (f"L4 earned {listing['validator']['passed']}/{listing['validator']['total']}, "
            "searchable by product.order")


# ------------------------------------------------------- canonicalization fuzz

STRING_POOL = [
    "", "plain", "quote\"backslash\\", "controls\x00\x01\x1f\x7f", "tab\tnewline\ncr\r",
    "café", "é combining", "中文键", "emoji 🧪🫖", "rtl مرحبا",
    "\u2028\u2029", "\U00010000 astral", "\ue000 private-use", "𝄞 music",
    "ﬀ ligature", "Ω≈ç√", "key/with/slashes", "a.b_c-d",
]
KEY_POOL = STRING_POOL + ["a", "A", "aa", "aA", "0", "10", "2", "_x", "é", "é"]


def random_value(rng, depth=0):
    choices = ["int", "str", "bool", "null"] + ([] if depth > 3 else ["list", "dict", "dict"])
    kind = rng.choice(choices)
    if kind == "int":
        return rng.choice([0, -0, 1, -1, 4500, -987654, 2**53 - 1, -(2**53 - 1),
                           rng.randint(-10**9, 10**9), rng.randint(-100, 100)])
    if kind == "str":
        return rng.choice(STRING_POOL)
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "null":
        return None
    if kind == "list":
        return [random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    keys = rng.sample(KEY_POOL, rng.randint(0, 5))
    return {k: random_value(rng, depth + 1) for k in keys}


def permute(value, rng):
    if isinstance(value, dict):
        items = [(k, permute(v, rng)) for k, v in value.items()]
        rng.shuffle(items)
        return dict(items)
    if isinstance(value, list):
        return [permute(v, rng) for v in value]
    return value


# Cases every implementation must reject identically (spec §1 subset).
REJECT_CASES = [
    {"amount": 45.5}, {"amount": 0.1}, {"n": 1e21}, {"n": 2**53},
    {"n": -(2**53)}, {"n": 9007199254740993}, {"s": "\ud800 lone"},
    {"s": "lone \udfff"}, {"\ud800key": 1}, [1, [2.5]], {"deep": {"x": 3.14}},
]
# Integral floats on the wire (4500.0) canonicalize as integers (JCS).
ACCEPT_CASES = [{"amount": 4500.0}, {"n": -0.0}, {"n": 1e15}]


def python_canonical(value):
    try:
        text = canonical_json(value)
    except (ValueError, TypeError) as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "text": text,
            "hash": hashlib.sha256(text.encode()).hexdigest()}


NODE_DRIVER = """
import { readFileSync } from "node:fs";
import { canonicalize as sdkCanonical } from "__SDK_CRYPTO__";
import { canonical as refCanonical } from "__REF_PROTOCOL__";
const cases = JSON.parse(readFileSync(process.argv[2], "utf8"));
const run = (fn, v) => {
  try {
    const text = fn(v);
    return { ok: true, text };
  } catch (e) { return { ok: false, error: String(e && e.message || e) }; }
};
console.log(JSON.stringify(cases.map((c) => ({ sdk: run(sdkCanonical, c), ref: run(refCanonical, c) }))));
"""


def node_canonical(cases):
    with tempfile.TemporaryDirectory() as tmp:
        cases_path = Path(tmp) / "cases.json"
        # ensure_ascii keeps lone surrogates representable in transport;
        # both parsers reconstruct the exact same strings.
        cases_path.write_text(json.dumps(cases, ensure_ascii=True))
        driver = Path(tmp) / "driver.ts"
        driver.write_text(NODE_DRIVER
                          .replace("__SDK_CRYPTO__", str(REPO / "sdk/typescript/src/crypto.ts"))
                          .replace("__REF_PROTOCOL__", str(REPO / "reference/typescript/src/protocol.ts")))
        out = subprocess.run(["node", str(driver), str(cases_path)],
                             capture_output=True, text=True, timeout=60)
        if out.returncode != 0:
            raise RuntimeError(out.stderr.strip()[-600:])
        return json.loads(out.stdout)


def canonical_fuzz(seed, n_cases):
    rng = random.Random(seed)
    valid = [random_value(rng) for _ in range(n_cases)]
    # Key-order permutations of the same objects must hash identically.
    permuted = [permute(v, rng) for v in valid]
    cases = valid + permuted + ACCEPT_CASES + REJECT_CASES
    py = [python_canonical(c) for c in cases]
    node = node_canonical(cases)

    mismatches = []
    for i, (p, nd) in enumerate(zip(py, node)):
        for impl in ("sdk", "ref"):
            q = nd[impl]
            if p["ok"] != q["ok"] or (p["ok"] and p["text"] != q["text"]):
                mismatches.append((i, impl, cases[i], p, q))
    assert not mismatches, (
        f"{len(mismatches)} Python/Node canonical divergences, first: {mismatches[0]}")

    for i in range(n_cases):
        assert py[i]["ok"] and py[i]["hash"] == py[i + n_cases]["hash"], \
            f"permutation {i} changed the hash"
    rejected = sum(1 for p in py[-len(REJECT_CASES):] if not p["ok"])
    assert rejected == len(REJECT_CASES), "a reject-case was accepted"
    return (f"{len(cases)} cases agree Python==TS SDK==reference; "
            f"{n_cases} permutations hash-stable; {rejected} invalid rejected by all")


# ---------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, default=20261220)
    ap.add_argument("--fuzz-cases", type=int, default=300)
    args = ap.parse_args()

    seller = Server(["node", "examples/independent-seller/server.mjs"])
    reference = Server(["node", "reference/typescript/src/server.ts"])
    registry = Server(["node", "registry/server.mjs"],
                      env={"REGISTRY_ALLOW_LOCAL": "1"}, health="/registry.json")
    cells = [
        ("TS SDK -> seller", lambda: ts_lifecycle(seller.base, "product.order", SELLER_PARAMS)),
        ("Python SDK -> reference",
         lambda: python_lifecycle(reference.base, "appointment.reserve", reference_params())),
        ("Python SDK -> seller",
         lambda: python_lifecycle(seller.base, "product.order", SELLER_PARAMS)),
        ("TS SDK -> reference",
         lambda: ts_lifecycle(reference.base, "appointment.reserve", reference_params())),
        ("MCP adapter -> seller", lambda: mcp_lifecycle(seller.base)),
        ("Registry -> seller", lambda: registry_vs_seller(seller.base, registry.base)),
        ("Canonicalization fuzz Py/Node",
         lambda: canonical_fuzz(args.seed, args.fuzz_cases)),
    ]
    try:
        print("Interop matrix")
        for name, fn in cells:
            try:
                record(name, True, fn())
            except Exception as e:  # keep going: the matrix is the report
                record(name, False, f"{type(e).__name__}: {e}"[:400])
    finally:
        for s in (seller, reference, registry):
            s.stop()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print("\nMatrix:")
    for name, ok, _ in RESULTS:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\n{passed}/{len(RESULTS)} interop cells passed.")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
