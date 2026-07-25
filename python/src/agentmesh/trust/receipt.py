"""Acknowledgments and receipts (ADD-TRUST-00 §3, §4).

Two envelopes rather than one dual-signed object. A combined object would need a
second signature-checking routine and would make "which bytes did each party
sign?" ambiguous — either the signatures are interchangeable and bound to no
role, or one signs over the other and the format acquires a substitution
surface. Two envelopes carry the same information with neither problem, and each
party can publish its half without waiting.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Literal

from agentmesh.core import (
    AddError,
    Signer,
    encode_multibase,
    envelope_digest,
    is_did_key,
    now_seconds,
    sign_envelope,
    verify_envelope,
)
from agentmesh.delegation import (
    assert_ability,
    assert_resource,
    is_concrete_ability,
    is_concrete_resource,
)

#: Envelope type for a provider's acceptance of an invocation.
ACK_TYPE = "add/ack"

#: Envelope type for a party's report of an outcome.
RECEIPT_TYPE = "add/receipt"

#: Domain-separation tag for response digests (§4.2). Distinct from the envelope
#: and argument tags so a response digest can never be confused with either.
_RESPONSE_DOMAIN_TAG = b"ADD/0.1:response\n"

OUTCOMES = ("success", "failure", "timeout", "refused", "invalid")
Outcome = Literal["success", "failure", "timeout", "refused", "invalid"]

_ACK_MEMBERS = ("inv", "aud", "at", "meta")
_RECEIPT_MEMBERS = (
    "sub",
    "inv",
    "ack",
    "cmd",
    "on",
    "outcome",
    "at",
    "latencyMs",
    "response",
    "settled",
    "chain",
    "meta",
)
_SETTLED_MEMBERS = ("currency", "amountMinor")

_CURRENCY = re.compile(r"^[A-Z]{3}$")

#: Receipts are historical records, so verification does not treat age as
#: invalidity; only a future timestamp is suspect.
_UNBOUNDED_SKEW = 2**53 - 1


def response_digest(body: bytes | str) -> str:
    """Digest of a response body, binding a receipt to what was returned.

    Computed over raw bytes rather than canonical JSON: a response may be any
    media type, and re-serializing it to canonicalize would change what is being
    attested.
    """
    raw = body.encode("utf-8") if isinstance(body, str) else body
    return encode_multibase(hashlib.sha256(_RESPONSE_DOMAIN_TAG + raw).digest(), "u")


def _assert_no_extra_members(
    value: dict[str, Any], allowed: tuple[str, ...], code: str, context: str
) -> None:
    for key in value:
        if key not in allowed:
            raise AddError(code, f"{context}: unknown member {key!r}", member=key)


def _assert_digest(value: object, field: str, code: str, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise AddError(code, f'{context}: "{field}" must be a non-empty digest string', field=field)
    return value


def _assert_unix_seconds(value: object, field: str, code: str, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 2**53 - 1:
        raise AddError(
            code, f'{context}: "{field}" must be a non-negative safe integer', field=field
        )
    return value


def assert_ack_payload(value: object, context: str = "ack") -> dict[str, Any]:
    """Validate an acknowledgment payload (§3)."""
    if not isinstance(value, dict):
        raise AddError("ACK_MALFORMED", f"{context}: payload must be an object")
    _assert_no_extra_members(value, _ACK_MEMBERS, "ACK_MALFORMED", context)

    inv = _assert_digest(value.get("inv"), "inv", "ACK_MALFORMED", context)
    if not is_did_key(value.get("aud")):
        raise AddError("ACK_MALFORMED", f'{context}: "aud" must be a did:key', aud=str(value.get("aud")))
    at = _assert_unix_seconds(value.get("at"), "at", "ACK_MALFORMED", context)

    meta = value.get("meta")
    if meta is not None and not isinstance(meta, dict):
        raise AddError("ACK_MALFORMED", f'{context}: "meta" must be an object')

    payload: dict[str, Any] = {"inv": inv, "aud": value["aud"], "at": at}
    if meta is not None:
        payload["meta"] = meta
    return payload


def _assert_settlement(value: object, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AddError("RECEIPT_MALFORMED", f'{context}: "settled" must be an object')
    _assert_no_extra_members(value, _SETTLED_MEMBERS, "RECEIPT_MALFORMED", f"{context}: settled")

    currency = value.get("currency")
    if not isinstance(currency, str) or not _CURRENCY.match(currency):
        raise AddError(
            "RECEIPT_MALFORMED",
            f'{context}: settled "currency" must match [A-Z]{{3}}',
            currency=str(currency),
        )
    amount = value.get("amountMinor")
    if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
        raise AddError(
            "RECEIPT_MALFORMED",
            f'{context}: settled "amountMinor" must be a non-negative safe integer',
        )
    return {"currency": currency, "amountMinor": amount}


def assert_receipt_payload(value: object, context: str = "receipt") -> dict[str, Any]:
    """Validate a receipt payload (§4)."""
    if not isinstance(value, dict):
        raise AddError("RECEIPT_MALFORMED", f"{context}: payload must be an object")
    _assert_no_extra_members(value, _RECEIPT_MEMBERS, "RECEIPT_MALFORMED", context)

    if not is_did_key(value.get("sub")):
        raise AddError("RECEIPT_MALFORMED", f'{context}: "sub" must be a did:key', sub=str(value.get("sub")))

    inv = _assert_digest(value.get("inv"), "inv", "RECEIPT_MALFORMED", context)
    ack = (
        None
        if value.get("ack") is None
        else _assert_digest(value["ack"], "ack", "RECEIPT_MALFORMED", context)
    )

    # A receipt records one concrete act, so wildcards are meaningless here for
    # the same reason they are forbidden in an invocation (ADD-DELEG-00 §8).
    try:
        cmd = assert_ability(value.get("cmd"), context)
        on = assert_resource(value.get("on"), context)
    except AddError as cause:
        raise AddError("RECEIPT_MALFORMED", str(cause)) from cause
    if not is_concrete_ability(cmd):
        raise AddError("RECEIPT_MALFORMED", f'{context}: "cmd" must not contain a wildcard', cmd=cmd)
    if not is_concrete_resource(on):
        raise AddError("RECEIPT_MALFORMED", f'{context}: "on" must not contain a wildcard', on=on)

    outcome = value.get("outcome")
    if outcome not in OUTCOMES:
        raise AddError(
            "RECEIPT_MALFORMED",
            f'{context}: "outcome" must be one of {", ".join(OUTCOMES)}',
            outcome=str(outcome),
        )

    at = _assert_unix_seconds(value.get("at"), "at", "RECEIPT_MALFORMED", context)

    payload: dict[str, Any] = {"sub": value["sub"], "inv": inv}
    if ack is not None:
        payload["ack"] = ack
    payload.update({"cmd": cmd, "on": on, "outcome": outcome, "at": at})

    if value.get("latencyMs") is not None:
        payload["latencyMs"] = _assert_unix_seconds(
            value["latencyMs"], "latencyMs", "RECEIPT_MALFORMED", context
        )
    if value.get("response") is not None:
        payload["response"] = _assert_digest(
            value["response"], "response", "RECEIPT_MALFORMED", context
        )
    if value.get("settled") is not None:
        payload["settled"] = _assert_settlement(value["settled"], context)
    if value.get("chain") is not None:
        payload["chain"] = _assert_digest(value["chain"], "chain", "RECEIPT_MALFORMED", context)

    meta = value.get("meta")
    if meta is not None:
        if not isinstance(meta, dict):
            raise AddError("RECEIPT_MALFORMED", f'{context}: "meta" must be an object')
        payload["meta"] = meta

    # Preserve declared order for readable diffs; JCS sorts keys when signing.
    return {key: payload[key] for key in _RECEIPT_MEMBERS if key in payload}


def issue_ack(
    signer: Signer,
    *,
    inv: str,
    aud: str,
    at: int | None = None,
    meta: dict[str, Any] | None = None,
    iat: int | None = None,
) -> dict[str, Any]:
    """Issue a provider acknowledgment, before the outcome is known (§3.1)."""
    issued_at = now_seconds() if iat is None else iat
    raw: dict[str, Any] = {"inv": inv, "aud": aud, "at": issued_at if at is None else at}
    if meta is not None:
        raw["meta"] = meta
    payload = assert_ack_payload(raw, "issue_ack")
    return sign_envelope(signer, ACK_TYPE, payload, iat=issued_at)


def issue_receipt(
    signer: Signer,
    *,
    sub: str,
    inv: str,
    cmd: str,
    on: str,
    outcome: Outcome,
    ack: str | None = None,
    at: int | None = None,
    latency_ms: int | None = None,
    response: str | None = None,
    settled: dict[str, Any] | None = None,
    chain: str | None = None,
    meta: dict[str, Any] | None = None,
    iat: int | None = None,
) -> dict[str, Any]:
    """Issue a receipt about a counterparty."""
    issued_at = now_seconds() if iat is None else iat

    # Checked before signing so the mistake surfaces where it is made.
    if sub == signer.did:
        raise AddError(
            "RECEIPT_SELF_ATTESTED",
            "an agent cannot attest itself; a self-attestation establishes nothing",
            subject=sub,
        )

    raw: dict[str, Any] = {"sub": sub, "inv": inv, "cmd": cmd, "on": on, "outcome": outcome}
    raw["at"] = issued_at if at is None else at
    if ack is not None:
        raw["ack"] = ack
    if latency_ms is not None:
        raw["latencyMs"] = latency_ms
    if response is not None:
        raw["response"] = response
    if settled is not None:
        raw["settled"] = settled
    if chain is not None:
        raw["chain"] = chain
    if meta is not None:
        raw["meta"] = meta

    payload = assert_receipt_payload(raw, "issue_receipt")
    return sign_envelope(signer, RECEIPT_TYPE, payload, iat=issued_at)


@dataclass(frozen=True)
class VerifiedAck:
    envelope: dict[str, Any]
    issuer: str
    payload: dict[str, Any]
    digest: str


@dataclass(frozen=True)
class VerifiedReceipt:
    envelope: dict[str, Any]
    issuer: str
    payload: dict[str, Any]
    digest: str


def verify_ack(
    value: object, *, now: int | None = None, clock_skew_seconds: int = _UNBOUNDED_SKEW
) -> VerifiedAck:
    """Verify an acknowledgment envelope and payload."""
    verified = verify_envelope(
        value, expected_type=ACK_TYPE, clock_skew_seconds=clock_skew_seconds, now=now
    )
    payload = assert_ack_payload(verified.payload)
    return VerifiedAck(
        envelope=verified.envelope,
        issuer=verified.envelope["iss"],
        payload=payload,
        digest=envelope_digest(verified.envelope),
    )


def verify_receipt(
    value: object, *, now: int | None = None, clock_skew_seconds: int = _UNBOUNDED_SKEW
) -> VerifiedReceipt:
    """Verify a receipt envelope and payload."""
    verified = verify_envelope(
        value, expected_type=RECEIPT_TYPE, clock_skew_seconds=clock_skew_seconds, now=now
    )
    payload = assert_receipt_payload(verified.payload)

    # Structurally meaningless rather than merely weak, so it is rejected
    # outright rather than discounted (§4).
    if payload["sub"] == verified.envelope["iss"]:
        raise AddError(
            "RECEIPT_SELF_ATTESTED", "receipt subject equals its issuer", subject=payload["sub"]
        )

    return VerifiedReceipt(
        envelope=verified.envelope,
        issuer=verified.envelope["iss"],
        payload=payload,
        digest=envelope_digest(verified.envelope),
    )


__all__ = [
    "ACK_TYPE",
    "OUTCOMES",
    "RECEIPT_TYPE",
    "Outcome",
    "VerifiedAck",
    "VerifiedReceipt",
    "assert_ack_payload",
    "assert_receipt_payload",
    "issue_ack",
    "issue_receipt",
    "response_digest",
    "verify_ack",
    "verify_receipt",
]
