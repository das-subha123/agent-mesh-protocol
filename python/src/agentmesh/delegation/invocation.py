"""Invocations: exercising a capability with proof of possession
(ADD-DELEG-00 §8).

A delegation chain on its own is a bearer credential — anyone who intercepts it
can present it. An invocation closes that gap: the holder signs a statement
naming the service, the command, the resource, the arguments, and the chain it
is exercising. A stolen chain is then useless without the holder's key.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Sequence

from agentmesh.core import (
    AddError,
    Signer,
    canonicalize,
    encode_multibase,
    is_did_key,
    now_seconds,
    sign_envelope,
    verify_envelope,
)

from .caveats import DEFAULT_CAVEAT_REGISTRY, CaveatRegistry
from .chain import EffectiveGrant, verify_chain
from .delegation import MIN_NONCE_BYTES, Delegation, random_nonce
from .ledger import ConsumptionLedger, ConsumptionRequest, NonceStore, Spend
from .matching import (
    assert_ability,
    assert_resource,
    is_concrete_ability,
    is_concrete_resource,
)

#: Envelope type for an invocation.
INVOCATION_TYPE = "add/invocation"

#: Domain-separation tag for argument digests (§8.1). Distinct from the envelope
#: tag so an argument digest can never collide with an envelope digest.
_ARGS_DOMAIN_TAG = b"ADD/0.1:args\n"

_PAYLOAD_MEMBERS = ("aud", "cmd", "on", "prf", "args", "nonce", "exp")

Invocation = dict[str, Any]


def arguments_digest(args: Any) -> str:
    """Compute the digest binding an invocation to its request body.

    ``args = multibase_u(SHA-256("ADD/0.1:args\\n" || JCS(arguments)))``
    """
    payload = _ARGS_DOMAIN_TAG + canonicalize(args).encode("utf-8")
    return encode_multibase(hashlib.sha256(payload).digest(), "u")


def _assert_invocation_payload(value: object, context: str = "invocation") -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AddError("INVOCATION_MALFORMED", f"{context}: payload must be an object")

    for key in value:
        if key not in _PAYLOAD_MEMBERS:
            raise AddError(
                "INVOCATION_MALFORMED", f"{context}: unknown payload member {key!r}", member=key
            )

    if not is_did_key(value.get("aud")):
        raise AddError(
            "INVOCATION_MALFORMED", f'{context}: "aud" must be a did:key', aud=str(value.get("aud"))
        )

    # An invocation is an act, not a grant: "I am exercising invoice/*" names no
    # action a verifier could authorize.
    try:
        cmd = assert_ability(value.get("cmd"), context)
    except AddError as cause:
        raise AddError("INVOCATION_MALFORMED", str(cause)) from cause
    if not is_concrete_ability(cmd):
        raise AddError("INVOCATION_MALFORMED", f'{context}: "cmd" must not contain a wildcard', cmd=cmd)

    try:
        on = assert_resource(value.get("on"), context)
    except AddError as cause:
        raise AddError("INVOCATION_MALFORMED", str(cause)) from cause
    if not is_concrete_resource(on):
        raise AddError("INVOCATION_MALFORMED", f'{context}: "on" must not contain a wildcard', on=on)

    for field in ("prf", "nonce"):
        member = value.get(field)
        if not isinstance(member, str) or not member:
            raise AddError(
                "INVOCATION_MALFORMED", f'{context}: "{field}" must be a non-empty string', field=field
            )

    args = value.get("args")
    if args is not None and not isinstance(args, str):
        raise AddError("INVOCATION_MALFORMED", f'{context}: "args" must be a string digest')

    exp = value.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int) or exp < 0:
        raise AddError("INVOCATION_MALFORMED", f'{context}: "exp" must be a non-negative safe integer')

    payload: dict[str, Any] = {
        "aud": value["aud"],
        "cmd": cmd,
        "on": on,
        "prf": value["prf"],
        "nonce": value["nonce"],
        "exp": exp,
    }
    if args is not None:
        payload["args"] = args
    return payload


def issue_invocation(
    signer: Signer,
    *,
    aud: str,
    cmd: str,
    on: str,
    prf: str,
    args: Any = None,
    args_digest: str | None = None,
    nonce: str | None = None,
    exp: int | None = None,
    ttl_seconds: int | None = None,
    iat: int | None = None,
) -> Invocation:
    """Issue an invocation signed by the chain's holder."""
    issued_at = now_seconds() if iat is None else iat

    if (exp is None) == (ttl_seconds is None):
        raise AddError(
            "INVOCATION_MALFORMED", 'exactly one of "exp" or "ttl_seconds" must be supplied'
        )
    expiry = exp if exp is not None else issued_at + int(ttl_seconds)  # type: ignore[arg-type]

    digest = args_digest if args_digest is not None else (None if args is None else arguments_digest(args))

    raw: dict[str, Any] = {
        "aud": aud,
        "cmd": cmd,
        "on": on,
        "prf": prf,
        "nonce": nonce if nonce is not None else random_nonce(MIN_NONCE_BYTES),
        "exp": expiry,
    }
    if digest is not None:
        raw["args"] = digest

    payload = _assert_invocation_payload(raw, "issue_invocation")
    return sign_envelope(signer, INVOCATION_TYPE, payload, iat=issued_at)


@dataclass(frozen=True)
class VerifiedInvocation:
    invocation: Invocation
    grant: EffectiveGrant
    holder: str
    cmd: str
    on: str


#: Sentinel distinguishing "no arguments supplied" from "the argument is None".
_UNSET = object()


def verify_invocation(
    invocation_value: object,
    chain_value: object,
    *,
    self_did: str,
    trusted_roots: Sequence[str],
    nonce_store: NonceStore,
    args: Any = _UNSET,
    now: int | None = None,
    clock_skew_seconds: int = 60,
    max_invocation_ttl_seconds: int = 300,
    caveat_registry: CaveatRegistry = DEFAULT_CAVEAT_REGISTRY,
    ledger: ConsumptionLedger | None = None,
    consume: ConsumptionRequest | None = None,
    **chain_options: Any,
) -> VerifiedInvocation:
    """Verify an invocation and the chain it exercises (§8.2).

    On success the caller may perform the requested operation; consumption has
    already been recorded if ``consume`` was supplied.
    """
    current = now_seconds() if now is None else now
    skew = clock_skew_seconds

    # Step 1: the invocation envelope itself.
    verified = verify_envelope(
        invocation_value, expected_type=INVOCATION_TYPE, clock_skew_seconds=skew, now=current
    )
    invocation = verified.envelope
    payload = _assert_invocation_payload(verified.payload)

    # Step 2: addressed to us. Checked early — an invocation for someone else is
    # not ours to evaluate, let alone to record consumption against.
    if payload["aud"] != self_did:
        raise AddError(
            "INVOCATION_AUDIENCE_MISMATCH",
            f"invocation is addressed to {payload['aud']}, not to {self_did}",
            audience=payload["aud"],
            self_did=self_did,
        )

    # Step 6: freshness, before the expensive chain verification.
    if current - skew > payload["exp"]:
        raise AddError(
            "INVOCATION_EXPIRED", "invocation has expired", exp=payload["exp"], now=current
        )
    lifetime = payload["exp"] - invocation["iat"]
    if lifetime > max_invocation_ttl_seconds:
        raise AddError(
            "INVOCATION_MALFORMED",
            f"invocation lifetime {lifetime}s exceeds the accepted maximum of "
            f"{max_invocation_ttl_seconds}s",
            ttl=lifetime,
            max_ttl=max_invocation_ttl_seconds,
        )

    # Step 5 and the chain itself: the requested command and resource must be
    # permitted by the chain.
    grant = verify_chain(
        chain_value,
        trusted_roots=trusted_roots,
        ability=payload["cmd"],
        resource=payload["on"],
        now=current,
        clock_skew_seconds=skew,
        caveat_registry=caveat_registry,
        ledger=ledger,
        **chain_options,
    )

    # Step 3: proof of possession — the signer must be the chain's holder.
    if invocation["iss"] != grant.holder:
        raise AddError(
            "INVOCATION_HOLDER_MISMATCH",
            f"invocation is signed by {invocation['iss']}, but the chain grants to {grant.holder}",
            issuer=invocation["iss"],
            holder=grant.holder,
        )

    # Step 4: the invocation names the chain it was minted against.
    if payload["prf"] != grant.proof:
        raise AddError(
            "INVOCATION_PROOF_MISMATCH",
            'invocation "prf" does not match the presented delegation chain',
            prf=payload["prf"],
            expected=grant.proof,
        )

    # §8.1: without this check the argument binding is decorative — an attacker
    # could swap the request body and the signature would still verify.
    if "args" in payload:
        if args is _UNSET:
            raise AddError(
                "INVOCATION_ARGS_MISMATCH",
                "invocation binds an argument digest, but no arguments were supplied to verify against",
            )
        actual = arguments_digest(args)
        if actual != payload["args"]:
            raise AddError(
                "INVOCATION_ARGS_MISMATCH",
                "received arguments do not match the digest signed in the invocation",
                expected=payload["args"],
                actual=actual,
            )

    # Step 7: at-most-once. Claimed after every other check so a rejected
    # invocation does not burn its nonce.
    if not nonce_store.claim(invocation["iss"], payload["nonce"], payload["exp"] + skew, current):
        raise AddError(
            "INVOCATION_REPLAYED",
            "invocation nonce has already been used",
            holder=invocation["iss"],
        )

    if consume is not None:
        if ledger is None:
            raise AddError(
                "DELEGATION_CAVEAT_FAILED", "consumption was requested but no ledger was supplied"
            )
        ledger.consume(grant.chain_id, consume, grant.limits)

    return VerifiedInvocation(
        invocation=invocation,
        grant=grant,
        holder=grant.holder,
        cmd=payload["cmd"],
        on=payload["on"],
    )


__all__ = [
    "INVOCATION_TYPE",
    "Invocation",
    "VerifiedInvocation",
    "arguments_digest",
    "issue_invocation",
    "verify_invocation",
]
