"""Framework-agnostic transports.

A tool wrapper cannot reach inside an arbitrary tool's own network code to
attach headers, so the credentials have to be handed somewhere explicit. These
are the two useful destinations.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable, Protocol

from agentmesh.core import AddError

from .guard import HEADER_ACK, HEADER_RECEIPT, AddTransport, TransportRequest, TransportResponse


class ToolLike(Protocol):
    """A minimal tool-like object: anything with an ``invoke`` method."""

    def invoke(self, input: Any, config: Any = None) -> Any: ...


def http_transport(
    url: str,
    *,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    timeout_seconds: float = 30.0,
    opener: Callable[..., Any] | None = None,
) -> AddTransport:
    """Send the tool input as a JSON body with the ADD headers attached.

    The response body is captured verbatim and returned for digesting, so the
    receipt binds to what was actually received rather than to a
    re-serialization of a parsed object.
    """
    do_open = opener or urllib.request.urlopen

    def transport(request: TransportRequest) -> TransportResponse:
        body = json.dumps(request.input).encode("utf-8")
        merged = {"content-type": "application/json", **(headers or {}), **request.headers}
        http_request = urllib.request.Request(url, data=body, headers=merged, method=method)

        try:
            with do_open(http_request, timeout=timeout_seconds) as response:
                raw = response.read().decode("utf-8")
                response_headers = {k.lower(): v for k, v in response.headers.items()}
        except urllib.error.HTTPError as error:
            # A non-2xx is a failed interaction. Raising routes it to the
            # failure path in guarded_call, which still mints a receipt.
            raise AddError(
                "ADAPTER_HTTP_ERROR",
                f"{url} responded {error.code}",
                status=error.code,
            ) from error

        try:
            output: Any = json.loads(raw)
        except ValueError:
            # A non-JSON body is returned verbatim rather than treated as an error.
            output = raw

        return TransportResponse(output=output, headers=response_headers, body=raw)

    return transport


__all__ = [
    "HEADER_ACK",
    "HEADER_RECEIPT",
    "ToolLike",
    "http_transport",
]
