"""``did:key`` identifiers for ADD agents (ADD-CORE-00 §3).

``did:key`` embeds the public key directly in the identifier, so an agent can be
verified with no network access, no registry, and no trusted third party. That
property is what lets the delegation layer be useful between two agents in a
single process, before any network of peers exists.
"""

from __future__ import annotations

import re

from .encoding import decode_base58btc, encode_base58btc
from .errors import AddError

#: Multicodec varint prefix for an Ed25519 public key (0xED as unsigned varint).
ED25519_MULTICODEC_PREFIX = b"\xed\x01"

ED25519_PUBLIC_KEY_LENGTH = 32

_DID_KEY_SCHEME = "did:key:"
_SUFFIX_SEPARATORS = re.compile(r"[#?/]")


def public_key_to_did_key(public_key: bytes) -> str:
    """Encode a 32-byte Ed25519 public key as a ``did:key`` identifier."""
    if len(public_key) != ED25519_PUBLIC_KEY_LENGTH:
        raise AddError(
            "KEY_INVALID",
            f"Ed25519 public key must be {ED25519_PUBLIC_KEY_LENGTH} bytes, got {len(public_key)}",
            length=len(public_key),
        )
    return _DID_KEY_SCHEME + "z" + encode_base58btc(ED25519_MULTICODEC_PREFIX + public_key)


def did_key_to_public_key(did: str) -> bytes:
    """Recover the Ed25519 public key embedded in a ``did:key`` identifier.

    Raises ``DID_UNSUPPORTED_METHOD`` for well-formed DIDs of another method, so
    callers can distinguish "we don't speak that method yet" from "that string
    is not a DID at all".
    """
    if not isinstance(did, str) or not did.startswith("did:"):
        raise AddError("DID_MALFORMED", "value is not a DID", did=str(did))

    if not did.startswith(_DID_KEY_SCHEME):
        parts = did.split(":")
        method = parts[1] if len(parts) > 1 else ""
        raise AddError(
            "DID_UNSUPPORTED_METHOD",
            f"ADD core resolves did:key only; got did:{method}",
            did=did,
            method=method,
        )

    # Strip any fragment (`#key-1`), query, or path so verification-method URLs
    # also work where a bare DID is expected.
    identifier = _SUFFIX_SEPARATORS.split(did[len(_DID_KEY_SCHEME) :])[0]
    if not identifier.startswith("z"):
        raise AddError(
            "DID_MALFORMED",
            "did:key must use base58btc multibase (prefix 'z')",
            did=did,
        )

    try:
        multicodec = decode_base58btc(identifier[1:])
    except AddError as cause:
        raise AddError(
            "DID_MALFORMED",
            "did:key identifier is not valid base58btc",
            did=did,
            cause=str(cause),
        ) from cause

    if not multicodec.startswith(ED25519_MULTICODEC_PREFIX):
        raise AddError(
            "DID_UNSUPPORTED_METHOD",
            "did:key does not encode an Ed25519 public key; ADD requires Ed25519",
            did=did,
        )

    public_key = multicodec[len(ED25519_MULTICODEC_PREFIX) :]
    if len(public_key) != ED25519_PUBLIC_KEY_LENGTH:
        raise AddError(
            "DID_MALFORMED",
            f"did:key carries {len(public_key)} key bytes, expected {ED25519_PUBLIC_KEY_LENGTH}",
            did=did,
        )
    return public_key


def is_did_key(value: object) -> bool:
    """True when ``value`` is a syntactically valid Ed25519 ``did:key``."""
    if not isinstance(value, str):
        return False
    try:
        did_key_to_public_key(value)
    except AddError:
        return False
    return True


def did_key_verification_method(did: str) -> str:
    """The verification method URL for a ``did:key``: ``<did>#<multibase-key>``."""
    return f"{did}#{did[len(_DID_KEY_SCHEME):]}"


__all__ = [
    "ED25519_MULTICODEC_PREFIX",
    "ED25519_PUBLIC_KEY_LENGTH",
    "public_key_to_did_key",
    "did_key_to_public_key",
    "is_did_key",
    "did_key_verification_method",
]
