"""Error taxonomy for the ADD Protocol.

Every failure surfaced by a conformant implementation carries a stable
machine-readable ``code``, so peers can react programmatically instead of
pattern-matching on human-readable strings.

The code strings here are identical to those in the TypeScript implementation;
they are normative in ADD-CORE-00 §8.
"""

from __future__ import annotations

from typing import Any, Literal

AddErrorCode = Literal[
    # Encoding / wire format
    "ENCODING_INVALID",
    "CANONICALIZATION_FAILED",
    # Identity
    "DID_UNSUPPORTED_METHOD",
    "DID_MALFORMED",
    "KEY_INVALID",
    # Envelope
    "ENVELOPE_MALFORMED",
    "ENVELOPE_VERSION_UNSUPPORTED",
    "ENVELOPE_TYPE_MISMATCH",
    "SIGNATURE_INVALID",
    "ISSUER_MISMATCH",
    "CLOCK_SKEW",
]


class AddError(Exception):
    """A protocol-level failure with a stable, machine-readable code."""

    __slots__ = ("code", "details")

    def __init__(self, code: AddErrorCode, message: str, **details: Any) -> None:
        super().__init__(f"[{code}] {message}")
        self.code: AddErrorCode = code
        self.details: dict[str, Any] = details


__all__ = ["AddError", "AddErrorCode"]
