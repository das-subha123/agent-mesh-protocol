"""Caveats: restrictions that accumulate down a delegation chain
(ADD-DELEG-00 §5).

Two rules govern everything here, and both are fail-closed:

- An unrecognized caveat type is rejected, never ignored. A caveat is a
  restriction; ignoring one converts a narrow grant into a broad one, inverting
  the issuer's intent.
- A stateful caveat with no ledger to enforce it is rejected. An unenforceable
  budget is not a satisfied budget.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol

from agentmesh.core import AddError

Caveat = dict[str, Any]

CAVEAT_BUDGET = "add/budget"
CAVEAT_MAX_INVOCATIONS = "add/max-invocations"

_CURRENCY = re.compile(r"^[A-Z]{3}$")


class CaveatHandler(Protocol):
    """Handles one caveat type.

    Register a handler to teach a verifier a new restriction. Verifiers lacking
    the handler reject tokens carrying it, which is the intended upgrade path:
    old verifiers refuse rather than over-honor.
    """

    type: str
    #: True when enforcement requires cumulative state (§5.4).
    stateful: bool

    def assert_valid(self, caveat: Caveat, context: str) -> None: ...

    def group_key(self, caveat: Caveat) -> str: ...

    def merge(self, a: Caveat, b: Caveat) -> Caveat: ...


CaveatRegistry = Mapping[str, CaveatHandler]


def _assert_non_negative_integer(value: object, field_name: str, context: str) -> int:
    # bool is a subclass of int in Python and must be excluded explicitly.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise AddError(
            "DELEGATION_MALFORMED",
            f'{context}: caveat "{field_name}" must be a non-negative safe integer',
            field=field_name,
            value=str(value),
        )
    if value > 2**53 - 1:
        raise AddError(
            "DELEGATION_MALFORMED",
            f'{context}: caveat "{field_name}" exceeds the safe integer range',
            field=field_name,
        )
    return value


def _assert_no_extra_members(caveat: Caveat, allowed: tuple[str, ...], context: str) -> None:
    for key in caveat:
        if key not in allowed:
            raise AddError(
                "DELEGATION_MALFORMED",
                f"{context}: caveat {caveat['type']} carries unknown member {key!r}",
                type=caveat["type"],
                member=key,
            )


class _BudgetHandler:
    type = CAVEAT_BUDGET
    stateful = True

    def assert_valid(self, caveat: Caveat, context: str) -> None:
        _assert_no_extra_members(caveat, ("type", "currency", "limitMinor"), context)
        currency = caveat.get("currency")
        if not isinstance(currency, str) or not _CURRENCY.match(currency):
            raise AddError(
                "DELEGATION_MALFORMED",
                f'{context}: caveat {CAVEAT_BUDGET} requires an ISO 4217 "currency" matching [A-Z]{{3}}',
                currency=str(currency),
            )
        # Minor units, because binary floating point cannot represent decimal
        # currency exactly and a signed authorization is the last place a
        # rounding discrepancy belongs.
        _assert_non_negative_integer(caveat.get("limitMinor"), "limitMinor", context)

    def group_key(self, caveat: Caveat) -> str:
        return str(caveat["currency"])

    def merge(self, a: Caveat, b: Caveat) -> Caveat:
        return {
            "type": CAVEAT_BUDGET,
            "currency": str(a["currency"]),
            "limitMinor": min(a["limitMinor"], b["limitMinor"]),
        }


class _MaxInvocationsHandler:
    type = CAVEAT_MAX_INVOCATIONS
    stateful = True

    def assert_valid(self, caveat: Caveat, context: str) -> None:
        _assert_no_extra_members(caveat, ("type", "limit"), context)
        _assert_non_negative_integer(caveat.get("limit"), "limit", context)

    def group_key(self, caveat: Caveat) -> str:
        return ""

    def merge(self, a: Caveat, b: Caveat) -> Caveat:
        return {"type": CAVEAT_MAX_INVOCATIONS, "limit": min(a["limit"], b["limit"])}


#: The caveat types defined by ADD-DELEG-00 §5.3.
DEFAULT_CAVEAT_REGISTRY: CaveatRegistry = {
    CAVEAT_BUDGET: _BudgetHandler(),
    CAVEAT_MAX_INVOCATIONS: _MaxInvocationsHandler(),
}


def with_caveat_handlers(*handlers: CaveatHandler) -> CaveatRegistry:
    """Extend the default registry with additional handlers."""
    registry = dict(DEFAULT_CAVEAT_REGISTRY)
    for handler in handlers:
        registry[handler.type] = handler
    return registry


def budget(currency: str, limit_minor: int) -> Caveat:
    """Convenience constructor for a budget caveat."""
    return {"type": CAVEAT_BUDGET, "currency": currency, "limitMinor": limit_minor}


def max_invocations(limit: int) -> Caveat:
    """Convenience constructor for an invocation-count caveat."""
    return {"type": CAVEAT_MAX_INVOCATIONS, "limit": limit}


def assert_caveats(
    value: object,
    registry: CaveatRegistry = DEFAULT_CAVEAT_REGISTRY,
    context: str = "delegation",
) -> list[Caveat]:
    """Validate a caveat list's structure.

    Unknown types raise ``DELEGATION_CAVEAT_UNKNOWN`` (§5.1) — the fail-closed
    rule.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        raise AddError("DELEGATION_MALFORMED", f"{context}: caveats must be an array")

    result: list[Caveat] = []
    for index, entry in enumerate(value):
        where = f"{context}: caveats[{index}]"
        if not isinstance(entry, dict):
            raise AddError("DELEGATION_MALFORMED", f"{where} must be an object")
        caveat_type = entry.get("type")
        if not isinstance(caveat_type, str) or not caveat_type:
            raise AddError("DELEGATION_MALFORMED", f'{where} requires a non-empty "type"')
        handler = registry.get(caveat_type)
        if handler is None:
            raise AddError(
                "DELEGATION_CAVEAT_UNKNOWN",
                f"{where}: no handler for caveat type {caveat_type!r}; "
                "refusing to honor a restriction this verifier cannot enforce",
                type=caveat_type,
            )
        handler.assert_valid(entry, where)
        result.append(entry)
    return result


def effective_caveats(
    per_link: list[list[Caveat]], registry: CaveatRegistry = DEFAULT_CAVEAT_REGISTRY
) -> list[Caveat]:
    """Reduce every link's caveats to the effective set (§5.2).

    The union across the chain, with same-type/same-group caveats merged to the
    most restrictive. Escalation is impossible by construction: a child stating
    a larger budget than its parent changes nothing, because the minimum still
    governs.
    """
    merged: dict[str, Caveat] = {}
    for caveats in per_link:
        for caveat in caveats:
            handler = registry.get(caveat["type"])
            if handler is None:
                raise AddError(
                    "DELEGATION_CAVEAT_UNKNOWN",
                    f"no handler for caveat type {caveat['type']!r}",
                    type=caveat["type"],
                )
            key = f"{caveat['type']} {handler.group_key(caveat)}"
            existing = merged.get(key)
            merged[key] = caveat if existing is None else handler.merge(existing, caveat)

    # Deterministic order so two verifiers report the same effective set.
    return [merged[key] for key in sorted(merged)]


@dataclass(frozen=True)
class ConsumptionLimits:
    """The cumulative limits a chain imposes."""

    #: Per-currency spend ceiling, in minor units.
    budgets: dict[str, int] = field(default_factory=dict)
    #: Ceiling on total invocations, if the chain sets one.
    max_invocations: int | None = None


def extract_limits(caveats: list[Caveat]) -> ConsumptionLimits:
    budgets: dict[str, int] = {}
    invocation_limit: int | None = None

    for caveat in caveats:
        if caveat["type"] == CAVEAT_BUDGET:
            budgets[str(caveat["currency"])] = caveat["limitMinor"]
        elif caveat["type"] == CAVEAT_MAX_INVOCATIONS:
            limit = caveat["limit"]
            invocation_limit = limit if invocation_limit is None else min(invocation_limit, limit)

    return ConsumptionLimits(budgets=budgets, max_invocations=invocation_limit)


def has_stateful_caveats(
    caveats: list[Caveat], registry: CaveatRegistry = DEFAULT_CAVEAT_REGISTRY
) -> bool:
    """True when any caveat requires cumulative state to enforce."""
    return any(getattr(registry.get(c["type"]), "stateful", False) for c in caveats)


__all__ = [
    "CAVEAT_BUDGET",
    "CAVEAT_MAX_INVOCATIONS",
    "DEFAULT_CAVEAT_REGISTRY",
    "Caveat",
    "CaveatHandler",
    "CaveatRegistry",
    "ConsumptionLimits",
    "assert_caveats",
    "budget",
    "effective_caveats",
    "extract_limits",
    "has_stateful_caveats",
    "max_invocations",
    "with_caveat_handlers",
]
