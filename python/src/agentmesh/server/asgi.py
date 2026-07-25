"""ASGI middleware — Starlette, FastAPI, and anything else speaking ASGI.

Imports nothing from Starlette or FastAPI: an ASGI app is a callable with a
fixed signature, so the middleware needs no framework at all and works with
whichever one is present.
"""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, MutableMapping

from agentmesh.core import AddError

from .verify import (
    HEADER_ACK,
    HEADER_RECEIPT,
    AddContext,
    ProviderOptions,
    issue_provider_receipt,
    problem_for,
    verify_add_request,
)

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]


class ADDVerificationMiddleware:
    """Verify ADD credentials before the application sees the request.

    ``app.add_middleware(ADDVerificationMiddleware, options=ProviderOptions(...))``

    A request reaches the application only if its delegation chain descends from
    a trusted root, its invocation is signed by the chain's holder, its argument
    digest matches the body actually received, and its nonce has not been seen.
    The verified context is placed on ``request.state.add_context``.

    Enabling ``auto_receipt`` buffers the response body, because the receipt
    binds to a digest of what was sent and the header must precede it. Fine for
    JSON APIs; leave it off for streaming endpoints and mint the receipt
    yourself.
    """

    def __init__(
        self,
        app: Any,
        options: ProviderOptions,
        *,
        auto_receipt: bool = False,
        path_prefix: str = "",
    ) -> None:
        self.app = app
        self.options = options
        self.auto_receipt = auto_receipt
        self.path_prefix = path_prefix

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or not scope.get("path", "").startswith(self.path_prefix):
            await self.app(scope, receive, send)
            return

        body_bytes, replay = await _buffer_body(receive)

        try:
            parsed: Any = json.loads(body_bytes) if body_bytes else None
        except ValueError:
            parsed = body_bytes.decode("utf-8", errors="replace")

        headers = {
            key.decode("latin-1"): value.decode("latin-1")
            for key, value in scope.get("headers", [])
        }

        try:
            context = verify_add_request(headers, parsed, self.options)
        except AddError as error:
            await _send_problem(send, problem_for(error))
            return

        # Placed on the scope before the application runs, so handlers can read
        # request.state.add_context.
        scope.setdefault("state", {})["add_context"] = context

        wrapped = _ResponseDecorator(send, context, self.options, self.auto_receipt)
        try:
            await self.app(scope, replay, wrapped.send)
        except BaseException:
            # A raising handler must still leave the client an acknowledgment.
            # Starlette's ServerErrorMiddleware sits *outside* this one, so its
            # 500 would go straight to the original `send` and never pass
            # through the header injection below. Emitting here is what keeps
            # the guarantee in ADD-TRUST-00 §3.1 true on the failure path.
            await wrapped.fail()
            raise
        await wrapped.finish()


async def _buffer_body(receive: Receive) -> tuple[bytes, Receive]:
    """Read the whole body, and return a `receive` that replays it.

    The argument digest binds to the body, so it has to be read here — and the
    application still needs to read it afterwards.
    """
    chunks: list[bytes] = []
    more = True
    while more:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunks.append(message.get("body", b"") or b"")
        more = message.get("more_body", False)

    body = b"".join(chunks)
    delivered = False

    async def replay() -> MutableMapping[str, Any]:
        nonlocal delivered
        if delivered:
            return {"type": "http.disconnect"}
        delivered = True
        return {"type": "http.request", "body": body, "more_body": False}

    return body, replay


class _ResponseDecorator:
    """Injects the acknowledgment, and optionally a receipt, into the response."""

    def __init__(
        self, send: Send, context: AddContext, options: ProviderOptions, auto_receipt: bool
    ) -> None:
        self._send = send
        self._context = context
        self._options = options
        self._auto_receipt = auto_receipt
        self._start: MutableMapping[str, Any] | None = None
        self._chunks: list[bytes] = []
        self._status = 200
        self._sent = False

    async def send(self, message: MutableMapping[str, Any]) -> None:
        if message["type"] == "http.response.start":
            # Held so the receipt header can be added once the body is known.
            self._start = message
            self._status = message.get("status", 200)
            return

        if message["type"] == "http.response.body":
            self._chunks.append(message.get("body", b"") or b"")
            if message.get("more_body", False):
                return
            await self._flush()
            return

        await self._send(message)

    async def finish(self) -> None:
        # An application that returned nothing at all still owes the client an
        # acknowledgment, so the response is completed here if it was not.
        if not self._sent and self._start is not None:
            await self._flush()

    async def fail(self) -> None:
        """Complete the response after the application raised."""
        if self._sent:
            return
        if self._start is None:
            payload = json.dumps(
                {
                    "type": "https://agentmesh.dev/problems/add-internal",
                    "title": "ADD_INTERNAL",
                    "status": 500,
                    "detail": "the handler raised before producing a response",
                    "code": "ADD_INTERNAL",
                }
            ).encode("utf-8")
            self._start = {
                "type": "http.response.start",
                "status": 500,
                "headers": [(b"content-type", b"application/problem+json")],
            }
            self._status = 500
            self._chunks = [payload]
        await self._flush()

    async def _flush(self) -> None:
        if self._sent or self._start is None:
            return
        self._sent = True

        body = b"".join(self._chunks)
        headers = list(self._start.get("headers", []))
        headers.append((HEADER_ACK.encode("latin-1"), self._context.ack_token.encode("latin-1")))

        if self._auto_receipt:
            outcome = (
                "failure" if self._status >= 500 else "refused" if self._status >= 400 else "success"
            )
            try:
                _, token = issue_provider_receipt(
                    self._context, self._options, outcome=outcome, body=body
                )
                headers.append((HEADER_RECEIPT.encode("latin-1"), token.encode("latin-1")))
            except AddError:
                # A receipt that cannot be minted must not take the response
                # down with it; the client still gets its answer.
                pass

        await self._send({**self._start, "headers": headers})
        await self._send({"type": "http.response.body", "body": body, "more_body": False})


async def _send_problem(send: Send, problem: dict[str, Any]) -> None:
    payload = json.dumps(problem).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": problem["status"],
            "headers": [
                (b"content-type", b"application/problem+json"),
                (b"content-length", str(len(payload)).encode("latin-1")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload, "more_body": False})


def add_context(request: Any) -> AddContext:
    """Read the verified context the middleware attached."""
    context = getattr(getattr(request, "state", None), "add_context", None)
    if context is None:
        raise AddError(
            "ADD_CONTEXT_MISSING",
            "no ADD context on the request; is ADDVerificationMiddleware installed?",
        )
    return context


__all__ = ["ADDVerificationMiddleware", "add_context"]
