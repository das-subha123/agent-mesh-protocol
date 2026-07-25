"""Chain serialization and verification (ADD-DELEG-00 §6, §7)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Sequence

from agentmesh.core import (
    AddError,
    canonicalize,
    decode_base64url,
    encode_base64url,
    envelope_digest,
    now_seconds,
    verify_envelope,
)

from .caveats import (
    DEFAULT_CAVEAT_REGISTRY,
    Caveat,
    CaveatRegistry,
    ConsumptionLimits,
    effective_caveats,
    extract_limits,
    has_stateful_caveats,
)
from .delegation import DELEGATION_TYPE, Delegation, assert_delegation_payload
from .ledger import ConsumptionLedger
from .matching import find_ability_escalation, permits_ability, permits_resource

#: Token format prefix (§6.2). Makes tokens identifiable and greppable.
TOKEN_PREFIX = "add1."

#: Default maximum chain length (§6.1).
DEFAULT_MAX_CHAIN_LENGTH = 8

#: Implementations MUST NOT default above this (§6.1).
MAX_ALLOWED_CHAIN_LENGTH = 16

#: Default maximum token size, checked before any parsing (§6.2).
DEFAULT_MAX_TOKEN_BYTES = 8192


def encode_token(value: Any) -> str:
    """Serialize a value as an ``add1.`` token.

    Used for both delegation chains and invocation envelopes; the caller knows
    which it expects.
    """
    return TOKEN_PREFIX + encode_base64url(canonicalize(value).encode("utf-8"))


def decode_token(token: object, max_bytes: int = DEFAULT_MAX_TOKEN_BYTES) -> Any:
    """Decode an ``add1.`` token.

    The size cap is enforced before decoding, because everything downstream —
    base64, JSON parsing, canonicalization, signature verification — is work an
    attacker would otherwise get to choose the cost of.
    """
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX):
        raise AddError(
            "DELEGATION_MALFORMED", f"token must be a string beginning with {TOKEN_PREFIX!r}"
        )
    if len(token) > max_bytes:
        raise AddError(
            "DELEGATION_MALFORMED",
            f"token exceeds {max_bytes} bytes",
            length=len(token),
            max_bytes=max_bytes,
        )

    try:
        raw = decode_base64url(token[len(TOKEN_PREFIX) :]).decode("utf-8")
    except (AddError, UnicodeDecodeError) as cause:
        raise AddError(
            "DELEGATION_MALFORMED", "token body is not valid base64url UTF-8", cause=str(cause)
        ) from cause

    try:
        return json.loads(raw)
    except ValueError as cause:
        raise AddError(
            "DELEGATION_MALFORMED", "token body is not valid JSON", cause=str(cause)
        ) from cause


@dataclass(frozen=True)
class EffectiveGrant:
    """What a verified chain actually authorizes."""

    #: Digest of the root delegation; the key for consumption accounting.
    chain_id: str
    #: Digest of the final delegation; what an invocation's ``prf`` must equal.
    proof: str
    #: The root authority the chain descends from.
    subject: str
    #: The agent entitled to exercise this grant.
    holder: str
    can: list[str]
    on: str
    nbf: int
    exp: int
    caveats: list[Caveat]
    limits: ConsumptionLimits
    chain: list[Delegation]


def verify_chain(
    value: object,
    *,
    trusted_roots: Sequence[str],
    now: int | None = None,
    clock_skew_seconds: int = 60,
    max_chain_length: int = DEFAULT_MAX_CHAIN_LENGTH,
    ability: str | None = None,
    resource: str | None = None,
    caveat_registry: CaveatRegistry = DEFAULT_CAVEAT_REGISTRY,
    ledger: ConsumptionLedger | None = None,
) -> EffectiveGrant:
    """Verify a delegation chain per §7.

    ``trusted_roots`` is required, with no default. Every guarantee in this
    layer reduces to trusting ``chain[0].iss``; a default that accepted any root
    would mean no security at all (§10.3).

    Steps run in the specified order and abort at the first failure. Cheap
    structural checks precede signature verification so that a malformed or
    over-long chain costs no cryptography.
    """
    current = now_seconds() if now is None else now
    skew = clock_skew_seconds
    max_length = min(max_chain_length, MAX_ALLOWED_CHAIN_LENGTH)

    # --- Step 1: structure -------------------------------------------------
    if not isinstance(value, list) or not value:
        raise AddError("DELEGATION_MALFORMED", "delegation chain must be a non-empty array")
    if len(value) > max_length:
        raise AddError(
            "DELEGATION_CHAIN_TOO_LONG",
            f"chain has {len(value)} links, maximum is {max_length}",
            length=len(value),
            max_chain_length=max_length,
        )

    # --- Step 2: envelopes, and Step 3: payloads ---------------------------
    chain: list[Delegation] = []
    payloads: list[dict[str, Any]] = []
    for index, entry in enumerate(value):
        verified = verify_envelope(
            entry, expected_type=DELEGATION_TYPE, clock_skew_seconds=skew, now=current
        )
        chain.append(verified.envelope)
        payloads.append(
            assert_delegation_payload(verified.payload, caveat_registry, f"chain[{index}]")
        )

    root = chain[0]

    # --- Step 4: root trust ------------------------------------------------
    if root["iss"] not in trusted_roots:
        raise AddError(
            "DELEGATION_ROOT_UNTRUSTED",
            f"chain root {root['iss']} is not a trusted authority",
            root=root["iss"],
        )

    # --- Steps 5-7: linkage and attenuation --------------------------------
    for index in range(1, len(chain)):
        parent = payloads[index - 1]
        child = payloads[index]
        link = chain[index]

        if link["iss"] != parent["aud"]:
            raise AddError(
                "DELEGATION_CHAIN_BROKEN",
                f"chain[{index}] is issued by {link['iss']}, but chain[{index - 1}] "
                f"delegates to {parent['aud']}",
                index=index,
                issuer=link["iss"],
                expected=parent["aud"],
            )

        escalated = find_ability_escalation(parent["can"], child["can"])
        if escalated is not None:
            raise AddError(
                "DELEGATION_ESCALATION",
                f"chain[{index}] claims ability {escalated!r}, which chain[{index - 1}] does not grant",
                index=index,
                ability=escalated,
                parent=parent["can"],
            )

        if not permits_resource(parent["on"], child["on"]):
            raise AddError(
                "DELEGATION_ESCALATION",
                f"chain[{index}] claims resource {child['on']!r}, which chain[{index - 1}] does not grant",
                index=index,
                resource=child["on"],
                parent=parent["on"],
            )

    # --- Step 8: validity window (intersection across links) ---------------
    effective_nbf = 0
    effective_exp = 2**53 - 1
    for index, payload in enumerate(payloads):
        effective_nbf = max(effective_nbf, payload.get("nbf", chain[index]["iat"]))
        effective_exp = min(effective_exp, payload["exp"])

    if current + skew < effective_nbf:
        raise AddError(
            "DELEGATION_NOT_YET_VALID",
            "delegation is not yet valid",
            nbf=effective_nbf,
            now=current,
        )
    if current - skew > effective_exp:
        raise AddError(
            "DELEGATION_EXPIRED", "delegation has expired", exp=effective_exp, now=current
        )

    # --- Step 9: caveats ---------------------------------------------------
    caveats = effective_caveats([p.get("caveats", []) for p in payloads], caveat_registry)
    limits = extract_limits(caveats)

    if has_stateful_caveats(caveats, caveat_registry) and ledger is None:
        # An unenforceable budget is not a satisfied budget (§5.4).
        raise AddError(
            "DELEGATION_CAVEAT_FAILED",
            "chain carries stateful caveats but no consumption ledger was supplied",
            caveats=[c["type"] for c in caveats],
        )

    final = payloads[-1]

    # --- Steps 10-11: requested ability and resource -----------------------
    # Each link already narrowed monotonically, so the final link is the
    # effective grant and is the only one that needs consulting.
    if ability is not None and not any(permits_ability(g, ability) for g in final["can"]):
        raise AddError(
            "DELEGATION_ABILITY_DENIED",
            f"chain does not permit ability {ability!r}",
            ability=ability,
            granted=final["can"],
        )
    if resource is not None and not permits_resource(final["on"], resource):
        raise AddError(
            "DELEGATION_RESOURCE_DENIED",
            f"chain does not permit resource {resource!r}",
            resource=resource,
            granted=final["on"],
        )

    return EffectiveGrant(
        chain_id=envelope_digest(root),
        proof=envelope_digest(chain[-1]),
        subject=root["iss"],
        holder=final["aud"],
        can=final["can"],
        on=final["on"],
        nbf=effective_nbf,
        exp=effective_exp,
        caveats=caveats,
        limits=limits,
        chain=chain,
    )


def verify_chain_token(
    token: object, *, max_token_bytes: int = DEFAULT_MAX_TOKEN_BYTES, **options: Any
) -> EffectiveGrant:
    """Decode an ``add1.`` delegation token and verify it."""
    return verify_chain(decode_token(token, max_token_bytes), **options)


__all__ = [
    "DEFAULT_MAX_CHAIN_LENGTH",
    "DEFAULT_MAX_TOKEN_BYTES",
    "MAX_ALLOWED_CHAIN_LENGTH",
    "TOKEN_PREFIX",
    "EffectiveGrant",
    "decode_token",
    "encode_token",
    "verify_chain",
    "verify_chain_token",
]
