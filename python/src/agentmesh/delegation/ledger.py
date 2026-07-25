"""Consumption accounting and replay protection (ADD-DELEG-00 §5.4, §8.2).

``add/budget`` and ``add/max-invocations`` bound *cumulative* consumption,
which no amount of signature checking can establish. A verifier honoring them
must consult a ledger keyed by the chain's root delegation digest.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Protocol

from agentmesh.core import AddError

from .caveats import ConsumptionLimits


@dataclass(frozen=True)
class ConsumptionTotals:
    invocations: int = 0
    #: Spend so far, keyed by ISO 4217 currency, in minor units.
    spent_minor: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class Spend:
    currency: str
    amount_minor: int


@dataclass(frozen=True)
class ConsumptionRequest:
    #: Invocations to record. Normally 1.
    invocations: int = 1
    #: Spend to record, if this invocation costs money.
    spend: Spend | None = None


class ConsumptionLedger(Protocol):
    """Records and bounds cumulative consumption for a delegation chain.

    Implementations **must** make :meth:`consume` atomic with respect to
    concurrent invocations. A check-then-debit that is not atomic lets
    simultaneous requests jointly exceed the limit, which is the entire failure
    mode a budget exists to prevent.
    """

    def totals(self, chain_id: str) -> ConsumptionTotals: ...

    def consume(
        self, chain_id: str, request: ConsumptionRequest, limits: ConsumptionLimits
    ) -> ConsumptionTotals: ...


class InMemoryConsumptionLedger:
    """Reference :class:`ConsumptionLedger` backed by a dict.

    Suitable for a single process. A lock guards the check-and-debit so threads
    cannot interleave. A multi-process deployment needs a ledger with real
    transactions — this class would silently grant each process its own full
    budget.
    """

    def __init__(self) -> None:
        self._state: dict[str, ConsumptionTotals] = {}
        self._lock = threading.Lock()

    def totals(self, chain_id: str) -> ConsumptionTotals:
        with self._lock:
            current = self._state.get(chain_id)
            if current is None:
                return ConsumptionTotals()
            return ConsumptionTotals(current.invocations, dict(current.spent_minor))

    def consume(
        self, chain_id: str, request: ConsumptionRequest, limits: ConsumptionLimits
    ) -> ConsumptionTotals:
        with self._lock:
            current = self._state.get(chain_id) or ConsumptionTotals()

            next_invocations = current.invocations + request.invocations
            if limits.max_invocations is not None and next_invocations > limits.max_invocations:
                raise AddError(
                    "DELEGATION_CAVEAT_FAILED",
                    f"invocation limit exceeded: {next_invocations} > {limits.max_invocations}",
                    chain_id=chain_id,
                    limit=limits.max_invocations,
                    attempted=next_invocations,
                )

            next_spend = dict(current.spent_minor)
            if request.spend is not None:
                currency = request.spend.currency
                limit = limits.budgets.get(currency)
                if limit is None:
                    raise AddError(
                        "DELEGATION_CAVEAT_FAILED",
                        f"chain authorizes no {currency} spend",
                        chain_id=chain_id,
                        currency=currency,
                    )
                total = next_spend.get(currency, 0) + request.spend.amount_minor
                if total > limit:
                    raise AddError(
                        "DELEGATION_CAVEAT_FAILED",
                        f"budget exceeded for {currency}: {total} > {limit} (minor units)",
                        chain_id=chain_id,
                        currency=currency,
                        limit_minor=limit,
                        attempted_minor=total,
                    )
                next_spend[currency] = total

            totals = ConsumptionTotals(next_invocations, next_spend)
            self._state[chain_id] = totals
            return ConsumptionTotals(totals.invocations, dict(totals.spent_minor))

    def reset(self) -> None:
        """Test and operational helper: forget all accounting."""
        with self._lock:
            self._state.clear()


class NonceStore(Protocol):
    """Tracks invocation nonces to enforce at-most-once semantics (§8.2 step 7)."""

    def claim(self, holder: str, nonce: str, expires_at: int, now: int) -> bool:
        """Record ``nonce`` for ``holder``; return ``False`` if already present.

        ``now`` is supplied by the verifier rather than read from the system
        clock. A store consulting its own clock could evict entries the verifier
        still considers live, and an early eviction silently re-permits a
        replay — the one thing this store exists to prevent.
        """
        ...


class InMemoryNonceStore:
    """Reference :class:`NonceStore` backed by a dict, evicting on expiry.

    Single-process only, for the same reason as
    :class:`InMemoryConsumptionLedger`: two processes would each accept the same
    invocation once.
    """

    def __init__(self) -> None:
        self._seen: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def claim(self, holder: str, nonce: str, expires_at: int, now: int) -> bool:
        key = (holder, nonce)
        with self._lock:
            # Opportunistic eviction keeps the cache bounded by the accepted
            # `exp` horizon rather than by total traffic.
            for seen_key in [k for k, expiry in self._seen.items() if expiry <= now]:
                del self._seen[seen_key]

            if key in self._seen:
                return False
            self._seen[key] = expires_at
            return True

    def reset(self) -> None:
        with self._lock:
            self._seen.clear()


__all__ = [
    "ConsumptionLedger",
    "ConsumptionRequest",
    "ConsumptionTotals",
    "InMemoryConsumptionLedger",
    "InMemoryNonceStore",
    "NonceStore",
    "Spend",
]
