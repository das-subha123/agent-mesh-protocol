"""LangChain-specific transport.

Calls an existing LangChain tool, offering the ADD headers through the
``configurable`` channel LangChain already uses for runtime values.
"""

from __future__ import annotations

import json
from typing import Any

from ..guard import AddTransport, TransportRequest, TransportResponse
from ..transport import ToolLike


def tool_transport(tool: ToolLike) -> AddTransport:
    """Call an existing tool, offering the ADD headers through ``configurable``.

    Be precise about what this does and does not achieve. Budget accounting,
    authority narrowing, and the signed audit trail are enforced *locally* by
    the guarded call and hold regardless. The headers only reach the wire if the
    wrapped tool chooses to read them from config and attach them — a tool that
    ignores them still gets every local protection, and none of the remote ones.
    For a service that verifies ADD credentials, use :func:`http_transport` or a
    transport that controls the request directly.
    """

    def transport(request: TransportRequest) -> TransportResponse:
        output = tool.invoke(request.input, {"configurable": {"add_headers": request.headers}})
        body = output if isinstance(output, str) else json.dumps(output, default=str)
        return TransportResponse(output=output, body=body)

    return transport


__all__ = ["tool_transport"]
