"""``agentmesh.core`` — identity and signing primitives for the ADD Protocol.

ADD (Agent Discovery, Delegation & Trust) is an overlay that sits above A2A and
MCP. Its three layers — discovery, capability delegation, and attestation — all
reduce to the same two operations: name an agent by a DID, and sign a structured
statement it can make. Those live here.

Specification: ``spec/add-core-00.md``.
"""

from .encoding import (
    BASE58_ALPHABET,
    BASE64URL_ALPHABET,
    bytes_equal,
    decode_base58btc,
    decode_base64url,
    decode_multibase,
    encode_base58btc,
    encode_base64url,
    encode_multibase,
)
from .did import (
    ED25519_PUBLIC_KEY_LENGTH,
    did_key_to_public_key,
    did_key_verification_method,
    is_did_key,
    public_key_to_did_key,
)
from .envelope import (
    ADD_VERSION,
    DEFAULT_CLOCK_SKEW_SECONDS,
    DOMAIN_TAG,
    ENVELOPE_FIELDS,
    VerifiedEnvelope,
    envelope_digest,
    envelope_signing_input,
    now_seconds,
    sign_envelope,
    verify_envelope,
)
from .errors import AddError, AddErrorCode
from .jcs import canonicalize
from .keys import (
    ED25519_SECRET_KEY_LENGTH,
    ED25519_SIGNATURE_LENGTH,
    KeyPair,
    KeyPairSigner,
    Signer,
    create_signer,
    export_secret_key,
    generate_key_pair,
    generate_signer,
    import_secret_key,
    key_pair_from_secret_key,
    verify_signature,
)

__all__ = [
    "ADD_VERSION",
    "AddError",
    "AddErrorCode",
    "BASE58_ALPHABET",
    "BASE64URL_ALPHABET",
    "DEFAULT_CLOCK_SKEW_SECONDS",
    "DOMAIN_TAG",
    "ED25519_PUBLIC_KEY_LENGTH",
    "ED25519_SECRET_KEY_LENGTH",
    "ED25519_SIGNATURE_LENGTH",
    "ENVELOPE_FIELDS",
    "KeyPair",
    "KeyPairSigner",
    "Signer",
    "VerifiedEnvelope",
    "bytes_equal",
    "canonicalize",
    "create_signer",
    "decode_base58btc",
    "decode_base64url",
    "decode_multibase",
    "did_key_to_public_key",
    "did_key_verification_method",
    "encode_base58btc",
    "encode_base64url",
    "encode_multibase",
    "envelope_digest",
    "envelope_signing_input",
    "export_secret_key",
    "generate_key_pair",
    "generate_signer",
    "import_secret_key",
    "is_did_key",
    "key_pair_from_secret_key",
    "now_seconds",
    "public_key_to_did_key",
    "sign_envelope",
    "verify_envelope",
    "verify_signature",
]
