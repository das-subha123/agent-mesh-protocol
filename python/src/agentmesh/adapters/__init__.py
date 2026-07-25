"""Framework adapters for the ADD Protocol.

The guarded-call core in :mod:`agentmesh.adapters.guard` is framework-agnostic:
it narrows authority, binds the request to a key, carries the credentials, and
records the outcome. Each adapter under this package is only the *binding* — the
small amount of code that knows how a particular framework invokes a tool.

Every adapter is optional and imports its framework lazily or not at all, so
installing ``agentmesh`` never pulls in a framework you are not using.
"""

from .guard import (
    AddTransport,
    Budget,
    Enforcement,
    GuardedCallResult,
    GuardOptions,
    TransportRequest,
    TransportResponse,
    budget_from_major,
    guarded_call,
)
from .transport import ToolLike, http_transport

__all__ = [
    "AddTransport",
    "Budget",
    "Enforcement",
    "GuardOptions",
    "GuardedCallResult",
    "ToolLike",
    "TransportRequest",
    "TransportResponse",
    "budget_from_major",
    "guarded_call",
    "http_transport",
]
