"""Minting and validating individual delegations (ADD-DELEG-00 §2)."""

from __future__ import annotations

import secrets
from typing import Any, Sequence

from agentmesh.core import (
    AddError,
    Signer,
    decode_multibase,
    encode_multibase,
    is_did_key,
    now_seconds,
    sign_envelope,
)

from .caveats import DEFAULT_CAVEAT_REGISTRY, Caveat, CaveatRegistry, assert_caveats
from .matching import (
    assert_ability,
    assert_resource,
    find_ability_escalation,
    permits_resource,
)

#: Envelope type for a delegation.
DELEGATION_TYPE = "add/delegation"

#: Minimum entropy for a nonce, in bytes (§2).
MIN_NONCE_BYTES = 16

#: The members a delegation payload may carry. Anything else is rejected.
_PAYLOAD_MEMBERS = ("aud", "can", "on", "exp", "nbf", "nonce", "caveats", "meta")

Delegation = dict[str, Any]
DelegationChain = list[Delegation]


def random_nonce(size: int = MIN_NONCE_BYTES) -> str:
    """Generate a fresh nonce with at least :data:`MIN_NONCE_BYTES` of entropy."""
    return encode_multibase(secrets.token_bytes(max(size, MIN_NONCE_BYTES)), "u")


def _assert_unix_seconds(value: object, field: str, context: str) -> int:
    # bool is a subclass of int in Python and must be excluded explicitly.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 2**53 - 1:
        raise AddError(
            "DELEGATION_MALFORMED",
            f'{context}: "{field}" must be a non-negative safe integer',
            field=field,
            value=str(value),
        )
    return value


def _assert_nonce(value: object, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise AddError("DELEGATION_MALFORMED", f'{context}: "nonce" must be a non-empty string')
    try:
        decoded = decode_multibase(value)
    except AddError as cause:
        raise AddError(
            "DELEGATION_MALFORMED", f'{context}: "nonce" is not valid multibase', cause=str(cause)
        ) from cause
    if len(decoded) < MIN_NONCE_BYTES:
        raise AddError(
            "DELEGATION_MALFORMED",
            f'{context}: "nonce" carries {len(decoded)} bytes, minimum is {MIN_NONCE_BYTES}',
            length=len(decoded),
        )
    return value


def assert_delegation_payload(
    value: object,
    registry: CaveatRegistry = DEFAULT_CAVEAT_REGISTRY,
    context: str = "delegation",
) -> dict[str, Any]:
    """Validate a delegation payload's structure (§2, §3, §4, §5).

    Unknown members are rejected rather than ignored: an unrecognized
    authorization field is one this verifier cannot enforce, and honoring the
    token anyway would defeat whatever constraint its author believed they set.
    """
    if not isinstance(value, dict):
        raise AddError("DELEGATION_MALFORMED", f"{context}: payload must be an object")

    for key in value:
        if key not in _PAYLOAD_MEMBERS:
            raise AddError(
                "DELEGATION_MALFORMED",
                f"{context}: unknown payload member {key!r}",
                member=key,
            )

    if not is_did_key(value.get("aud")):
        raise AddError(
            "DELEGATION_MALFORMED", f'{context}: "aud" must be a did:key', aud=str(value.get("aud"))
        )

    can = value.get("can")
    if not isinstance(can, list) or not can:
        raise AddError("DELEGATION_MALFORMED", f'{context}: "can" must be a non-empty array')
    abilities = [assert_ability(a, f"{context}: can[{i}]") for i, a in enumerate(can)]

    on = assert_resource(value.get("on"), context)
    exp = _assert_unix_seconds(value.get("exp"), "exp", context)

    nbf = None if value.get("nbf") is None else _assert_unix_seconds(value["nbf"], "nbf", context)
    if nbf is not None and nbf > exp:
        raise AddError("DELEGATION_MALFORMED", f'{context}: "nbf" is after "exp"', nbf=nbf, exp=exp)

    nonce = None if value.get("nonce") is None else _assert_nonce(value["nonce"], context)
    caveats = assert_caveats(value.get("caveats"), registry, context)

    meta = value.get("meta")
    if meta is not None and not isinstance(meta, dict):
        raise AddError("DELEGATION_MALFORMED", f'{context}: "meta" must be an object')

    payload: dict[str, Any] = {"aud": value["aud"], "can": abilities, "on": on, "exp": exp}
    if nbf is not None:
        payload["nbf"] = nbf
    if nonce is not None:
        payload["nonce"] = nonce
    if value.get("caveats") is not None:
        payload["caveats"] = caveats
    if meta is not None:
        payload["meta"] = meta
    return payload


def issue_delegation(
    signer: Signer,
    *,
    aud: str,
    can: Sequence[str],
    on: str,
    exp: int | None = None,
    ttl_seconds: int | None = None,
    nbf: int | None = None,
    nonce: str | None = None,
    omit_nonce: bool = False,
    caveats: Sequence[Caveat] | None = None,
    meta: dict[str, Any] | None = None,
    iat: int | None = None,
    caveat_registry: CaveatRegistry = DEFAULT_CAVEAT_REGISTRY,
) -> Delegation:
    """Issue a root delegation — one whose issuer is the authority itself."""
    issued_at = now_seconds() if iat is None else iat

    if (exp is None) == (ttl_seconds is None):
        raise AddError(
            "DELEGATION_MALFORMED", 'exactly one of "exp" or "ttl_seconds" must be supplied'
        )
    expiry = exp if exp is not None else issued_at + int(ttl_seconds)  # type: ignore[arg-type]

    resolved_nonce = None if omit_nonce else (nonce if nonce is not None else random_nonce())

    raw: dict[str, Any] = {"aud": aud, "can": list(can), "on": on, "exp": expiry}
    if nbf is not None:
        raw["nbf"] = nbf
    if resolved_nonce is not None:
        raw["nonce"] = resolved_nonce
    if caveats is not None:
        raw["caveats"] = list(caveats)
    if meta is not None:
        raw["meta"] = meta

    payload = assert_delegation_payload(raw, caveat_registry, "issue_delegation")
    return sign_envelope(signer, DELEGATION_TYPE, payload, iat=issued_at)


def attenuate_delegation(
    signer: Signer,
    parent: Sequence[Delegation],
    *,
    caveat_registry: CaveatRegistry = DEFAULT_CAVEAT_REGISTRY,
    **options: Any,
) -> DelegationChain:
    """Extend a chain with a further-attenuated delegation.

    The narrowing rules are checked here as well as at verification time. That
    duplication is intentional: a mistake caught at mint time names the exact
    ability that escalated, whereas the same mistake caught at a remote verifier
    surfaces as an opaque rejection hours later.
    """
    if not parent:
        raise AddError("DELEGATION_MALFORMED", "cannot attenuate an empty chain")

    parent_payload = assert_delegation_payload(
        parent[-1]["payload"], caveat_registry, "attenuate_delegation: parent"
    )

    if signer.did != parent_payload["aud"]:
        raise AddError(
            "DELEGATION_CHAIN_BROKEN",
            f"only the parent's audience may attenuate it: signer is {signer.did}, "
            f"parent grants to {parent_payload['aud']}",
            signer=signer.did,
            expected=parent_payload["aud"],
        )

    escalated = find_ability_escalation(parent_payload["can"], list(options["can"]))
    if escalated is not None:
        raise AddError(
            "DELEGATION_ESCALATION",
            f"cannot delegate ability {escalated!r}; it is not permitted by the parent grant "
            f"[{', '.join(parent_payload['can'])}]",
            ability=escalated,
            parent=parent_payload["can"],
        )

    if not permits_resource(parent_payload["on"], options["on"]):
        raise AddError(
            "DELEGATION_ESCALATION",
            f"cannot delegate resource {options['on']!r}; it is not permitted by the parent grant "
            f"{parent_payload['on']!r}",
            resource=options["on"],
            parent=parent_payload["on"],
        )

    # A wider validity window is not an escalation: the effective window is the
    # intersection across the chain (§7 step 8), so the parent still governs.
    child = issue_delegation(signer, caveat_registry=caveat_registry, **options)
    return [*parent, child]


__all__ = [
    "DELEGATION_TYPE",
    "MIN_NONCE_BYTES",
    "Delegation",
    "DelegationChain",
    "assert_delegation_payload",
    "attenuate_delegation",
    "issue_delegation",
    "random_nonce",
]
