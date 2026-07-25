"""Ability and resource matching (ADD-DELEG-00 §3, §4).

These predicates are the entire authorization surface of the delegation layer:
if either is too generous by one case, every chain in the system is too
generous. They are deliberately written to be exhaustively enumerable rather
than clever.
"""

from __future__ import annotations

import re

from agentmesh.core import AddError

#: Ability segments are restricted so that no separator can be smuggled in.
_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")


def assert_ability(value: object, context: str) -> str:
    """Validate an ability string per §3.

    Accepts ``*``, ``ns/*``, or ``ns/action``. Everything else is rejected,
    including empty segments, extra slashes, and wildcards elsewhere.
    """
    if not isinstance(value, str) or not value:
        raise AddError(
            "DELEGATION_MALFORMED", f"{context}: ability must be a non-empty string", value=str(value)
        )
    if value == "*":
        return value

    parts = value.split("/")
    if len(parts) != 2:
        raise AddError(
            "DELEGATION_MALFORMED",
            f'{context}: ability must be "*", "namespace/*", or "namespace/action"; got {value!r}',
            value=value,
        )
    namespace, action = parts
    if not _SEGMENT.match(namespace):
        raise AddError(
            "DELEGATION_MALFORMED",
            f"{context}: ability namespace {namespace!r} is not [A-Za-z0-9._-]+",
            value=value,
        )
    if action != "*" and not _SEGMENT.match(action):
        raise AddError(
            "DELEGATION_MALFORMED",
            f'{context}: ability action {action!r} is not [A-Za-z0-9._-]+ or "*"',
            value=value,
        )
    return value


def is_concrete_ability(value: str) -> bool:
    """True when ``value`` names one concrete action (no wildcard)."""
    return value != "*" and not value.endswith("/*")


def permits_ability(granted: str, requested: str) -> bool:
    """Does ``granted`` permit ``requested``? (§3.1)

    Matching is case-sensitive, and only the explicit ``/*`` form widens — so
    ``ns/read`` does not permit ``ns/read-all``.
    """
    if granted == "*":
        return True
    if granted == requested:
        return True
    if granted.endswith("/*"):
        # Retain the slash so `ns/*` cannot reach `nsother/...`.
        return requested.startswith(granted[:-1])
    return False


def attenuates_abilities(parent: list[str], child: list[str]) -> bool:
    """Is every ability in ``child`` permitted by some ability in ``parent``? (§3.2)"""
    return all(any(permits_ability(g, r) for g in parent) for r in child)


def find_ability_escalation(parent: list[str], child: list[str]) -> str | None:
    """Return the first ability in ``child`` that ``parent`` does not permit."""
    for requested in child:
        if not any(permits_ability(granted, requested) for granted in parent):
            return requested
    return None


def assert_resource(value: object, context: str) -> str:
    """Validate a resource string per §4."""
    if not isinstance(value, str) or not value:
        raise AddError(
            "DELEGATION_MALFORMED",
            f"{context}: resource must be a non-empty string",
            value=str(value),
        )
    # A bare `*` is the only place a wildcard may stand alone; otherwise it must
    # terminate a `/`-delimited prefix.
    if value != "*" and "*" in value and not value.endswith("/*"):
        raise AddError(
            "DELEGATION_MALFORMED",
            f'{context}: resource wildcard is only valid as "*" or a trailing "/*"; got {value!r}',
            value=value,
        )
    if value.endswith("/*") and "*" in value[:-2]:
        raise AddError(
            "DELEGATION_MALFORMED",
            f"{context}: resource may contain at most one wildcard; got {value!r}",
            value=value,
        )
    return value


def is_concrete_resource(value: str) -> bool:
    """True when ``value`` names one concrete resource (no wildcard)."""
    return value != "*" and not value.endswith("/*")


def permits_resource(granted: str, requested: str) -> bool:
    """Does ``granted`` permit ``requested``? (§4.1)

    Comparison is byte for byte. No URI normalization is performed,
    deliberately: a verifier that normalizes differently from the issuer grants
    access the issuer never intended, and that mismatch is a classic
    authorization bypass.
    """
    if granted == "*":
        return True
    if granted == requested:
        return True
    if granted.endswith("/*"):
        # `.../docs/*` yields the prefix `.../docs/`, so `.../docsecret` cannot match.
        return requested.startswith(granted[:-1])
    return False


__all__ = [
    "assert_ability",
    "assert_resource",
    "attenuates_abilities",
    "find_ability_escalation",
    "is_concrete_ability",
    "is_concrete_resource",
    "permits_ability",
    "permits_resource",
]
