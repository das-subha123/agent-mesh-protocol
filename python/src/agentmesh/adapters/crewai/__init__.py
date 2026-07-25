"""``agentmesh.adapters.crewai`` — ADD Protocol client-side adapter for CrewAI.

The same guarantees as the LangChain adapter, over CrewAI's call convention:
authority narrowed to one ability on one resource, a spend cap in integer minor
units, and a signed receipt for every attempt including the failures.

Built as a generality check on the client interface, and it passed: the whole
adapter is the binding below. Nothing in the protocol, and nothing in
:func:`agentmesh.adapters.guard.guarded_call`, had to change to support a second
framework.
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
from ..transport import http_transport
from .wrapper import crewai_tool_transport, wrap_add_tool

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
    "TransportRequest",
    "TransportResponse",
    "budget_from_major",
    "crewai_tool_transport",
    "guarded_call",
    "http_transport",
    "wrap_add_tool",
]
