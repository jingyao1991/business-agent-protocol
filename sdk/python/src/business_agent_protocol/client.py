"""Personal-agent client for the Business Agent Protocol.

Runs the lifecycle discover -> capabilities -> quote -> approve ->
execute -> receipt (plus status/cancel follow-up), verifying every
business signature and the quote ``commitment_hash`` before trusting
an object (spec/CANONICALIZATION.md section 4). Stdlib only
(``urllib`` for HTTP).

Approval safety: :meth:`BapClient.approve` requires the caller to pass
the exact ``commitment_hash`` explicitly and refuses to sign anything
that does not match the verified quote. The SDK cannot prove the user
consented -- your approval surface must show the signed quote's terms
and obtain explicit confirmation before calling ``approve`` (see
spec/APPROVAL-UX.md). Never auto-approve.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

from .canonical import commitment_hash, hashes_equal, sign_document, verify_document
from .ed25519 import Ed25519KeyPair

__all__ = ["BapClient", "BapError", "BapVerificationError"]


class BapError(Exception):
    """A BAP error object returned by the business (schemas/error.schema.json)."""

    def __init__(self, status: int, body: Any):
        self.status = status
        self.body = body
        if isinstance(body, Mapping):
            self.code = body.get("code")
            self.category = body.get("category")
            message = body.get("message") or json.dumps(body)
        else:
            self.code = None
            self.category = None
            message = str(body)
        super().__init__(f"HTTP {status} {self.code or ''}: {message}".strip())


class BapVerificationError(Exception):
    """A received object failed signature or commitment_hash verification."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class BapClient:
    """Client for one business, identified by its base URL.

    ``base_url`` is the business origin, e.g. ``https://bistro.example``
    (discovery is fetched from ``/.well-known/business-agent.json``).
    A fresh ephemeral agent keypair is generated unless ``keypair`` is
    supplied; ``pseudonymous_id`` defaults to a random pairwise ID --
    never send raw user identity.
    """

    def __init__(
        self,
        base_url: str,
        *,
        keypair: Optional[Ed25519KeyPair] = None,
        agent_key_id: str = "python-sdk-agent-1",
        pseudonymous_id: Optional[str] = None,
        platform: str = "business-agent-protocol-python",
        timeout: float = 10.0,
        headers: Optional[Mapping[str, str]] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.keypair = keypair or Ed25519KeyPair.generate()
        self.agent_key_id = agent_key_id
        self.pseudonymous_id = pseudonymous_id or f"user_{uuid.uuid4().hex[:8]}"
        self.platform = platform
        self.timeout = timeout
        self.headers = dict(headers or {})
        self.discovery: Optional[dict] = None
        self._business_keys: dict[str, str] = {}
        self._capabilities_url: Optional[str] = None
        self._actions_url: Optional[str] = None
        self._quote_hashes: dict[str, dict] = {}

    # -- transport ---------------------------------------------------------

    def _request(self, method: str, url: str, body: Optional[Mapping[str, Any]] = None) -> Any:
        request = urllib.request.Request(
            url,
            method=method,
            data=None if body is None else json.dumps(body).encode("utf-8"),
            headers={"content-type": "application/json", "accept": "application/json",
                     **self.headers},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = raw
            raise BapError(err.code, parsed) from None

    def _resolve_endpoint(self, endpoint_url: str) -> str:
        """Map a discovery endpoint URL onto the connected base.

        Discovery URLs are canonical https URLs. When connected to a
        loopback base (local development / reference server) whose
        origin differs, only the pathname is used. Otherwise the
        endpoint URL is used verbatim (relative URLs resolve against
        the base).
        """
        absolute = urllib.parse.urljoin(self.base_url + "/", endpoint_url)
        base = urllib.parse.urlparse(self.base_url)
        target = urllib.parse.urlparse(absolute)
        loopback = base.hostname in ("127.0.0.1", "localhost", "::1")
        if loopback and (target.scheme, target.netloc) != (base.scheme, base.netloc):
            return urllib.parse.urlunparse(
                (base.scheme, base.netloc, target.path, "", target.query, "")
            )
        return absolute

    # -- verification --------------------------------------------------------

    def _verify_business_doc(self, doc: Mapping[str, Any], what: str) -> None:
        sig = doc.get("signature") if isinstance(doc, Mapping) else None
        key_id = sig.get("key_id") if isinstance(sig, Mapping) else None
        public_key = self._business_keys.get(key_id) if key_id else None
        if public_key is None:
            raise BapVerificationError(
                f"{what}: signature key_id {key_id!r} is not in the discovery signing_keys"
            )
        if not verify_document(doc, public_key):
            raise BapVerificationError(f"{what}: signature does not verify")

    # -- lifecycle -----------------------------------------------------------

    def discover(self) -> dict:
        """Fetch and verify the discovery document; returns it."""
        doc = self._request("GET", f"{self.base_url}/.well-known/business-agent.json")
        if not isinstance(doc, dict):
            raise BapVerificationError("discovery document is not a JSON object")
        keys = {}
        for entry in doc.get("signing_keys") or []:
            if isinstance(entry, Mapping) and entry.get("algorithm") == "Ed25519":
                if entry.get("status") != "revoked":
                    keys[entry.get("key_id")] = entry.get("public_key")
        self._business_keys = {k: v for k, v in keys.items() if k and v}
        if not self._business_keys:
            raise BapVerificationError("discovery document publishes no usable Ed25519 signing_keys")
        self._verify_business_doc(doc, "discovery document")
        endpoints = doc.get("endpoints") or {}
        if not endpoints.get("capabilities") or not endpoints.get("actions"):
            raise BapVerificationError("discovery document lacks capabilities/actions endpoints")
        self._capabilities_url = self._resolve_endpoint(endpoints["capabilities"])
        self._actions_url = self._resolve_endpoint(endpoints["actions"]).rstrip("/")
        self.discovery = doc
        return doc

    def _ensure_discovered(self) -> None:
        if self.discovery is None:
            self.discover()

    def capabilities(self) -> list:
        """List the business's typed capabilities."""
        self._ensure_discovered()
        result = self._request("GET", self._capabilities_url)
        if isinstance(result, Mapping):
            return list(result.get("capabilities") or [])
        return list(result)

    def quote(self, capability_id: str, parameters: Mapping[str, Any]) -> dict:
        """Request a binding quote; verifies hash and signature."""
        self._ensure_discovered()
        quote = self._request(
            "POST",
            f"{self._actions_url}/quote",
            {"capability_id": capability_id, "parameters": dict(parameters)},
        )
        self._verify_quote(quote)
        return quote

    def _verify_quote(self, quote: Mapping[str, Any]) -> None:
        if not isinstance(quote, Mapping):
            raise BapVerificationError("quote is not a JSON object")
        if not hashes_equal(quote.get("commitment_hash"), commitment_hash(quote)):
            raise BapVerificationError(
                "quote commitment_hash does not recompute from the quote contents"
            )
        self._verify_business_doc(quote, "quote")
        if quote.get("quote_id"):
            self._quote_hashes[quote["quote_id"]] = quote["commitment_hash"]

    def approve(
        self,
        quote: Mapping[str, Any],
        *,
        commitment_hash: Mapping[str, Any],
        approver: Optional[Mapping[str, Any]] = None,
        scope: Optional[Mapping[str, Any]] = None,
        payment_authorization: Optional[Mapping[str, Any]] = None,
        approval_method: str = "explicit_confirmation",
        purpose: Optional[str] = None,
        data_fields_consented: Optional[list] = None,
        expires_at: Optional[str] = None,
    ) -> dict:
        """Sign and record a user approval bound to ``commitment_hash``.

        ``commitment_hash`` is required and must be passed explicitly --
        it is the hash your approval surface showed the user. If it does
        not equal the verified quote's hash, nothing is signed or sent.

        ``payment_authorization``, when given, may omit
        ``commitment_hash``/``amount_cap`` (filled from the verified
        quote); if present they must match. Token references only --
        never raw payment credentials.
        """
        self._ensure_discovered()
        self._verify_quote(quote)
        if not hashes_equal(commitment_hash, quote.get("commitment_hash")):
            raise BapVerificationError(
                "explicit commitment_hash does not match the quote; refusing to approve"
            )
        price = quote.get("price")
        payment = None
        if payment_authorization is not None:
            payment = dict(payment_authorization)
            if "commitment_hash" in payment and not hashes_equal(
                payment["commitment_hash"], commitment_hash
            ):
                raise BapVerificationError(
                    "payment_authorization is bound to a different commitment_hash"
                )
            payment.setdefault("commitment_hash", dict(commitment_hash))
            payment.setdefault("amount_cap", price)
            payment.setdefault("status", "authorized")
        approval = sign_document(
            {
                "approval_id": str(uuid.uuid4()),
                "quote_id": quote["quote_id"],
                "capability_id": quote["capability_id"],
                "commitment_hash": dict(commitment_hash),
                "approver": dict(approver) if approver else {
                    "type": "user",
                    "pseudonymous_id": self.pseudonymous_id,
                    "platform": self.platform,
                },
                "approved_at": _now_iso(),
                "expires_at": expires_at or quote["expires_at"],
                "single_use": True,
                "nonce": f"nonce-{uuid.uuid4()}",
                "scope": dict(scope) if scope else {
                    "max_amount": price,
                    "data_fields_consented": data_fields_consented
                    or ["user.pseudonymous_id"],
                    **({"purpose": purpose} if purpose else {}),
                },
                "approval_method": approval_method,
                **({"payment_authorization": payment} if payment is not None else {}),
                "extensions": {
                    "org.businessagentprotocol.reference": {
                        "agent_signing_key": self.keypair.signing_key(self.agent_key_id)
                    }
                },
            },
            self.keypair,
            self.agent_key_id,
        )
        recorded = self._request("POST", f"{self._actions_url}/approve", approval)
        if not isinstance(recorded, Mapping) or recorded.get("approval_id") != approval["approval_id"]:
            raise BapVerificationError("recorded approval does not match the approval sent")
        if not hashes_equal(recorded.get("commitment_hash"), commitment_hash):
            raise BapVerificationError("recorded approval is bound to a different commitment_hash")
        if not verify_document(recorded, self.keypair.public_key_b64url):
            raise BapVerificationError("recorded approval signature does not verify")
        return dict(recorded)

    def execute(
        self,
        quote_id: str,
        approval_id: str,
        *,
        idempotency_key: Optional[str] = None,
        expected_commitment_hash: Optional[Mapping[str, Any]] = None,
    ) -> dict:
        """Execute an approved quote idempotently; verifies the receipt."""
        self._ensure_discovered()
        receipt = self._request(
            "POST",
            f"{self._actions_url}/execute",
            {
                "quote_id": quote_id,
                "approval_id": approval_id,
                "idempotency_key": idempotency_key or f"exec_{uuid.uuid4()}",
            },
        )
        self._verify_receipt(receipt, expected_commitment_hash or self._quote_hashes.get(quote_id))
        return receipt

    def _verify_receipt(self, receipt: Any, expected_hash: Optional[Mapping[str, Any]]) -> None:
        if not isinstance(receipt, Mapping):
            raise BapVerificationError("receipt is not a JSON object")
        self._verify_business_doc(receipt, "receipt")
        if expected_hash is not None and not hashes_equal(
            receipt.get("commitment_hash"), expected_hash
        ):
            raise BapVerificationError(
                "receipt commitment_hash does not match the approved quote"
            )

    def receipt(self, receipt_id: str) -> dict:
        """Fetch a signed receipt by ID and verify it."""
        self._ensure_discovered()
        receipt = self._request(
            "GET", f"{self._actions_url}/receipts/{urllib.parse.quote(receipt_id, safe='')}"
        )
        self._verify_receipt(receipt, None)
        return receipt

    def status(self, receipt_id: str) -> dict:
        """Follow-up status; verifies any signed lifecycle events."""
        self._ensure_discovered()
        status = self._request(
            "GET", f"{self._actions_url}/status/{urllib.parse.quote(receipt_id, safe='')}"
        )
        if isinstance(status, Mapping):
            for event in status.get("lifecycle_events") or []:
                self._verify_business_doc(event, f"lifecycle event {event.get('event_type')}")
        return status

    def cancel(self, receipt_id: str, *, idempotency_key: Optional[str] = None) -> dict:
        """Cancel idempotently; verifies the signed cancellation receipt."""
        self._ensure_discovered()
        cancellation = self._request(
            "POST",
            f"{self._actions_url}/cancel",
            {
                "receipt_id": receipt_id,
                "idempotency_key": idempotency_key or f"cancel_{uuid.uuid4()}",
            },
        )
        self._verify_receipt(cancellation, None)
        return cancellation
