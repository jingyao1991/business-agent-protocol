"""Merchant Agent Protocol -- Python SDK (Draft 0.1).

Stdlib-only personal-agent client plus the canonicalization, hashing,
and Ed25519 signing primitives defined by spec/CANONICALIZATION.md.
See sdk/python/README.md for a quickstart.
"""

from .canonical import (
    canonical_json,
    canonicalize,
    DuplicateKeyError,
    parse_json_strict,
    CAPABILITY_SEMANTIC_FIELDS,
    capability_hash,
    commitment_hash,
    hashes_equal,
    sha256_hash,
    sign_document,
    verify_document,
    verify_with_signing_key,
)
from .client import (
    MerchantAgentProtocolClient,
    MerchantAgentProtocolError,
    MerchantAgentProtocolVerificationError,
    is_key_usable_for_document,
    key_policy_violation,
    money_equal,
    payment_purpose_for_quote,
    quote_terms_violation,
    format_money,
    approval_preview,
    simulated_payment_authorization,
)
from .ed25519 import (
    USING_CRYPTOGRAPHY,
    Ed25519KeyPair,
    b64url_decode,
    b64url_encode,
    ed25519_sign,
    ed25519_verify,
    generate_keypair,
)

__version__ = "0.1.0"

__all__ = [
    "MerchantAgentProtocolClient",
    "MerchantAgentProtocolError",
    "MerchantAgentProtocolVerificationError",
    "Ed25519KeyPair",
    "USING_CRYPTOGRAPHY",
    "b64url_decode",
    "b64url_encode",
    "canonical_json",
    "canonicalize",
    "DuplicateKeyError",
    "parse_json_strict",
    "capability_hash",
    "CAPABILITY_SEMANTIC_FIELDS",
    "commitment_hash",
    "ed25519_sign",
    "ed25519_verify",
    "generate_keypair",
    "hashes_equal",
    "is_key_usable_for_document",
    "key_policy_violation",
    "money_equal",
    "payment_purpose_for_quote",
    "quote_terms_violation",
    "format_money",
    "approval_preview",
    "simulated_payment_authorization",
    "sha256_hash",
    "sign_document",
    "verify_document",
    "verify_with_signing_key",
    "__version__",
]
