"""Ed25519 key material and the ``Signer`` protocol (ADD-CORE-00 §2).

Signing is expressed as a protocol rather than a raw key so that the layers
above never assume the private key is a local byte string. A production agent
will often hold its identity in a KMS or an HSM; all of those satisfy ``Signer``
without any change to the delegation, discovery, or attestation layers.

Unlike the TypeScript implementation, these operations are synchronous. That is
a deliberate idiomatic divergence, not a protocol difference: signing is a
microsecond-scale CPU operation, and ``cryptography`` exposes it synchronously.
The wire format is identical.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .did import ED25519_PUBLIC_KEY_LENGTH, public_key_to_did_key
from .encoding import decode_multibase, encode_multibase
from .errors import AddError

ED25519_SECRET_KEY_LENGTH = 32
ED25519_SIGNATURE_LENGTH = 64


@dataclass(frozen=True)
class KeyPair:
    """A raw Ed25519 keypair. ``secret_key`` is the 32-byte seed."""

    did: str
    public_key: bytes
    secret_key: bytes


@runtime_checkable
class Signer(Protocol):
    """Anything that can produce Ed25519 signatures for a known DID."""

    @property
    def did(self) -> str:
        """The DID whose public key verifies signatures from this signer."""
        ...

    def sign(self, message: bytes) -> bytes:
        """Sign ``message``, returning a 64-byte Ed25519 signature."""
        ...


class KeyPairSigner:
    """A :class:`Signer` backed by a local keypair."""

    __slots__ = ("_key_pair", "_private_key")

    def __init__(self, key_pair: KeyPair) -> None:
        self._key_pair = key_pair
        self._private_key = Ed25519PrivateKey.from_private_bytes(key_pair.secret_key)

    @property
    def did(self) -> str:
        return self._key_pair.did

    @property
    def key_pair(self) -> KeyPair:
        return self._key_pair

    def sign(self, message: bytes) -> bytes:
        return self._private_key.sign(message)


def generate_key_pair() -> KeyPair:
    """Generate a fresh Ed25519 identity from the platform CSPRNG."""
    private_key = Ed25519PrivateKey.generate()
    return _key_pair_from_private_key(private_key)


def key_pair_from_secret_key(secret_key: bytes) -> KeyPair:
    """Reconstruct a keypair from a stored 32-byte secret seed."""
    if len(secret_key) != ED25519_SECRET_KEY_LENGTH:
        raise AddError(
            "KEY_INVALID",
            f"Ed25519 secret key must be {ED25519_SECRET_KEY_LENGTH} bytes, got {len(secret_key)}",
            length=len(secret_key),
        )
    return _key_pair_from_private_key(Ed25519PrivateKey.from_private_bytes(secret_key))


def _key_pair_from_private_key(private_key: Ed25519PrivateKey) -> KeyPair:
    secret_key = private_key.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    public_key = private_key.public_key().public_bytes(
        encoding=Encoding.Raw, format=PublicFormat.Raw
    )
    return KeyPair(
        did=public_key_to_did_key(public_key),
        public_key=public_key,
        secret_key=secret_key,
    )


def create_signer(key_pair: KeyPair) -> Signer:
    """Wrap a local keypair as a :class:`Signer`."""
    return KeyPairSigner(key_pair)


def generate_signer() -> tuple[KeyPair, Signer]:
    """A brand-new identity and its signer in one call."""
    key_pair = generate_key_pair()
    return key_pair, create_signer(key_pair)


def export_secret_key(key_pair: KeyPair) -> str:
    """Serialize a secret key as multibase text, for config files and key stores."""
    return encode_multibase(key_pair.secret_key, "u")


def import_secret_key(encoded: str) -> KeyPair:
    """Inverse of :func:`export_secret_key`."""
    return key_pair_from_secret_key(decode_multibase(encoded))


def verify_signature(signature: bytes, message: bytes, public_key: bytes) -> bool:
    """Verify a raw Ed25519 signature.

    Returns ``False`` for malformed input rather than raising: signature checks
    run on attacker-controlled bytes, and an exception on the hot path is a
    denial-of-service lever.
    """
    if len(signature) != ED25519_SIGNATURE_LENGTH or len(public_key) != ED25519_PUBLIC_KEY_LENGTH:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


__all__ = [
    "ED25519_SECRET_KEY_LENGTH",
    "ED25519_SIGNATURE_LENGTH",
    "KeyPair",
    "KeyPairSigner",
    "Signer",
    "generate_key_pair",
    "generate_signer",
    "key_pair_from_secret_key",
    "create_signer",
    "export_secret_key",
    "import_secret_key",
    "verify_signature",
]
