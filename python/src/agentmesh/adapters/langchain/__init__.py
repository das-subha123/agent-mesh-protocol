"""``agentmesh.adapters.langchain`` — ADD Protocol client-side adapter for LangChain.

Gives an existing LangChain tool bounded authority, a spend cap in integer minor
units, and a signed audit trail, without rewriting the agent loop.

Scope, stated plainly: this is the *client* half. It narrows what a call may do,
scopes the credential so it expires with the call, and records a receipt for
every attempt including the failures. For the enforcing half, see
``agentmesh.server``.

The guarded-call core lives in :mod:`agentmesh.adapters.guard` and is shared
with every other adapter; it is re-exported here for convenience.
"""

from ..guard import (
    HEADER_ACK,
    HEADER_DELEGATION,
    HEADER_INVOCATION,
    HEADER_RECEIPT,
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
from ..transport import ToolLike, http_transport
from .transport import tool_transport
from .wrapper import wrap_add_tool

__all__ = [
    "HEADER_ACK",
    "HEADER_DELEGATION",
    "HEADER_INVOCATION",
    "HEADER_RECEIPT",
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
    "tool_transport",
    "wrap_add_tool",
]
