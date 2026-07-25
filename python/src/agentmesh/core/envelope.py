"""The ADD signed envelope — the single wire primitive every layer builds on.

A delegation token, an agent manifest, and an attestation receipt are all the
same structure with a different ``typ`` and ``payload``. Verifiers therefore
need exactly one signature-checking routine, and a new message type costs a
constant rather than a new security review.

See ADD-CORE-00 §5–§7.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Mapping, NamedTuple

from .did import did_key_to_public_key
from .encoding import decode_multibase, encode_multibase
from .errors import AddError
from .jcs import canonicalize
from .keys import Signer, verify_signature

#: Wire version of the envelope format.
ADD_VERSION = "0.1"

#: Domain-separation tag mixed into every signing input (ADD-CORE-00 §6.2).
DOMAIN_TAG = f"ADD/{ADD_VERSION}:envelope\n".encode("utf-8")

#: Default tolerance for a peer's clock running ahead of ours.
DEFAULT_CLOCK_SKEW_SECONDS = 60

#: The complete set of top-level fields an envelope may carry.
ENVELOPE_FIELDS = frozenset({"add", "typ", "iss", "iat", "payload", "sig"})

_SIGNED_FIELDS = ("add", "typ", "iss", "iat", "payload")


def now_seconds() -> int:
    """Seconds since the Unix epoch, truncated to an integer."""
    return int(time.time())


class VerifiedEnvelope(NamedTuple):
    """The result of a successful verification."""

    envelope: dict[str, Any]
    issuer: str
    payload: Any


def envelope_signing_input(envelope: Mapping[str, Any]) -> bytes:
    """Compute the exact bytes an envelope's signature covers.

    Public because higher layers need to reference a token by the bytes that
    were actually signed, not by a re-serialization that might differ.
    """
    unsigned = {field: envelope[field] for field in _SIGNED_FIELDS}
    return DOMAIN_TAG + canonicalize(unsigned).encode("utf-8")


def envelope_digest(envelope: Mapping[str, Any]) -> str:
    """A stable content identifier: multibase SHA-256 over the signing input."""
    return encode_multibase(hashlib.sha256(envelope_signing_input(envelope)).digest(), "u")


def sign_envelope(
    signer: Signer,
    typ: str,
    payload: Any,
    *,
    iat: int | None = None,
) -> dict[str, Any]:
    """Build and sign an envelope of the given type."""
    if not isinstance(typ, str) or not typ:
        raise AddError("ENVELOPE_MALFORMED", "envelope type must be a non-empty string")

    issued_at = now_seconds() if iat is None else iat
    if isinstance(issued_at, bool) or not isinstance(issued_at, int) or issued_at < 0:
        raise AddError("ENVELOPE_MALFORMED", "iat must be a non-negative integer", iat=issued_at)

    unsigned: dict[str, Any] = {
        "add": ADD_VERSION,
        "typ": typ,
        "iss": signer.did,
        "iat": issued_at,
        "payload": payload,
    }

    signature = signer.sign(envelope_signing_input(unsigned))
    return {**unsigned, "sig": encode_multibase(signature, "u")}


def verify_envelope(
    value: Any,
    *,
    expected_type: str | None = None,
    expected_issuer: str | None = None,
    max_age_seconds: int | None = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    now: int | None = None,
) -> VerifiedEnvelope:
    """Verify an envelope's structure, signature, and freshness.

    Raises :class:`AddError` with a specific code on every failure path, so
    callers can distinguish a malformed message from a forged one — the two
    warrant very different responses from an agent.
    """
    envelope = _assert_envelope_shape(value)

    if envelope["add"] != ADD_VERSION:
        raise AddError(
            "ENVELOPE_VERSION_UNSUPPORTED",
            f"unsupported ADD version {envelope['add']!r}; this implementation speaks {ADD_VERSION}",
            got=envelope["add"],
            expected=ADD_VERSION,
        )

    if expected_type is not None and envelope["typ"] != expected_type:
        raise AddError(
            "ENVELOPE_TYPE_MISMATCH",
            f"expected envelope type {expected_type}, got {envelope['typ']}",
            got=envelope["typ"],
            expected=expected_type,
        )

    if expected_issuer is not None and envelope["iss"] != expected_issuer:
        raise AddError(
            "ISSUER_MISMATCH",
            f"expected issuer {expected_issuer}, got {envelope['iss']}",
            got=envelope["iss"],
            expected=expected_issuer,
        )

    current = now_seconds() if now is None else now
    if envelope["iat"] > current + clock_skew_seconds:
        raise AddError(
            "CLOCK_SKEW",
            "envelope was issued in the future",
            iat=envelope["iat"],
            now=current,
            clock_skew_seconds=clock_skew_seconds,
        )
    if max_age_seconds is not None and envelope["iat"] < current - max_age_seconds:
        raise AddError(
            "CLOCK_SKEW",
            "envelope is older than the accepted maximum age",
            iat=envelope["iat"],
            now=current,
            max_age_seconds=max_age_seconds,
        )

    # A malformed signature or DID is a client error, not a crypto failure; keep
    # the codes distinct so the caller can tell garbage from forgery.
    try:
        signature = decode_multibase(envelope["sig"])
    except AddError as cause:
        raise AddError(
            "SIGNATURE_INVALID", "signature is not valid multibase", cause=str(cause)
        ) from cause

    public_key = did_key_to_public_key(envelope["iss"])
    if not verify_signature(signature, envelope_signing_input(envelope), public_key):
        raise AddError(
            "SIGNATURE_INVALID",
            "signature does not verify against the issuer DID",
            issuer=envelope["iss"],
            typ=envelope["typ"],
        )

    return VerifiedEnvelope(envelope=envelope, issuer=envelope["iss"], payload=envelope["payload"])


def _assert_envelope_shape(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AddError("ENVELOPE_MALFORMED", "envelope must be a JSON object")

    # The signing input enumerates its fields, so anything extra at the top
    # level is unauthenticated data riding along inside a signed message.
    # Reject it rather than let a downstream reader mistake it for verified
    # content (ADD-CORE-00 §5.3).
    for key in value:
        if key not in ENVELOPE_FIELDS:
            raise AddError(
                "ENVELOPE_MALFORMED",
                f"unknown top-level envelope field {key!r}; extension data belongs in payload",
                field=key,
            )

    for field in ("add", "typ", "iss", "sig"):
        member = value.get(field)
        if not isinstance(member, str) or not member:
            raise AddError(
                "ENVELOPE_MALFORMED",
                f'envelope field "{field}" must be a non-empty string',
                field=field,
            )

    iat = value.get("iat")
    # bool is a subclass of int in Python, so it must be excluded explicitly.
    if isinstance(iat, bool) or not isinstance(iat, int) or iat < 0:
        raise AddError(
            "ENVELOPE_MALFORMED",
            'envelope field "iat" must be a non-negative integer',
            field="iat",
        )

    if "payload" not in value:
        raise AddError(
            "ENVELOPE_MALFORMED", 'envelope field "payload" is required', field="payload"
        )

    return dict(value)


__all__ = [
    "ADD_VERSION",
    "DEFAULT_CLOCK_SKEW_SECONDS",
    "DOMAIN_TAG",
    "ENVELOPE_FIELDS",
    "VerifiedEnvelope",
    "envelope_digest",
    "envelope_signing_input",
    "now_seconds",
    "sign_envelope",
    "verify_envelope",
]
