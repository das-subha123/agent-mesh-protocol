"""CrewAI binding.

Imports nothing from CrewAI. Like the LangChain binding, it copies the tool and
re-classes the copy into a dynamically created subclass, so the result is still
an instance of whatever it started as and CrewAI's agent loop accepts it
unchanged.

The one substantive difference between the two frameworks is the call
convention. A LangChain tool takes a single input object — ``invoke(input,
config)``. A CrewAI tool takes keyword arguments — ``run(**kwargs)``. So the
binding collects those kwargs into the one input object the guarded call binds
its argument digest over, and expands them again when calling through. That
mapping is the entire adapter; nothing in the protocol or in
:func:`agentmesh.adapters.guard.guarded_call` had to change to accommodate it.
"""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from typing import Any, Callable, TypeVar

from agentmesh.core import AddError

from ..guard import (
    AddTransport,
    GuardedCallResult,
    GuardOptions,
    TransportRequest,
    TransportResponse,
    guarded_call,
)

T = TypeVar("T")

_SUBCLASS_CACHE: dict[type, type] = {}


def crewai_tool_transport(tool: Any) -> AddTransport:
    """Call a CrewAI tool, expanding the bound input back into keyword arguments.

    As with the LangChain transport, the local guarantees — narrowed authority,
    budget accounting, a signed receipt per attempt — hold regardless of what
    the tool does. CrewAI tools generally perform their own work in process
    rather than calling out, so the ADD headers usually have nowhere to go; use
    :func:`agentmesh.adapters.http_transport` when the tool fronts a service
    that verifies.
    """

    def transport(request: TransportRequest) -> TransportResponse:
        arguments = request.input if isinstance(request.input, dict) else {"input": request.input}
        output = tool._run(**arguments)
        body = output if isinstance(output, str) else json.dumps(output, default=str)
        return TransportResponse(output=output, body=body)

    return transport


def _guarded_subclass(base: type) -> type:
    cached = _SUBCLASS_CACHE.get(base)
    if cached is not None:
        return cached

    def _run(self: Any, *args: Any, **kwargs: Any) -> Any:
        return self.__add_run__(*args, **kwargs)

    subclass = type(f"AddGuarded{base.__name__}", (base,), {"_run": _run})
    _SUBCLASS_CACHE[base] = subclass
    return subclass


def wrap_add_tool(
    tool: T,
    options: GuardOptions,
    *,
    on_result: Callable[[GuardedCallResult], None] | None = None,
) -> T:
    """Wrap a CrewAI tool so every call is delegated, bound, and receipted.

    ``options.transport`` defaults to calling the wrapped tool's own ``_run``.

    ``options.resource`` receives the collected keyword arguments as a dict, so
    a per-call resource can be derived from them exactly as it is for LangChain.
    """
    if not hasattr(tool, "_run") or not callable(tool._run):
        raise AddError(
            "ADAPTER_NOT_A_TOOL",
            "wrap_add_tool expects a CrewAI tool with a _run() method",
        )

    resolved = (
        options
        if options.transport is not None
        else replace(options, transport=crewai_tool_transport(tool))
    )

    def add_run(*args: Any, **kwargs: Any) -> Any:
        # CrewAI passes arguments by keyword. Positional arguments cannot be
        # named, so they cannot be bound into an argument digest a verifier
        # could reproduce — refusing is better than signing something the
        # provider will reconstruct differently.
        if args:
            raise AddError(
                "ADAPTER_POSITIONAL_ARGS",
                "guarded CrewAI tools must be called with keyword arguments, "
                "so the argument digest is reproducible by the verifier",
            )

        result = guarded_call(dict(kwargs), resolved)
        if on_result is not None:
            on_result(result)
        return result.output

    subclass = _guarded_subclass(type(tool))

    # Copy first so wrapping never mutates the caller's tool, then re-class the
    # copy. Pydantic permits __class__ assignment even though it forbids
    # shadowing a method with an instance attribute.
    guarded = copy.copy(tool)
    try:
        guarded.__class__ = subclass
    except TypeError as error:
        raise AddError(
            "ADAPTER_UNWRAPPABLE",
            f"cannot wrap {type(tool).__name__}: {error}. "
            "Pass an explicit transport and call guarded_call directly.",
        ) from error

    object.__setattr__(guarded, "__add_run__", add_run)
    return guarded  # type: ignore[return-value]


__all__ = ["crewai_tool_transport", "wrap_add_tool"]
