"""LangChain binding.

Deliberately imports nothing from LangChain. The wrapper copies the tool and
re-classes the copy into a dynamically created subclass, so the result is still
an instance of whatever class it started as — ``isinstance(t, BaseTool)`` still
holds, agent executors still accept it — without this package taking a
dependency that would need chasing across LangChain releases.

The mechanism differs from the TypeScript side only because Pydantic forbids
shadowing a method with an instance attribute; re-classing a copy achieves the
same result.
"""

from __future__ import annotations

import copy
from dataclasses import replace
from typing import Any, Callable, TypeVar

from agentmesh.core import AddError

from ..guard import GuardOptions, GuardedCallResult, guarded_call
from .transport import tool_transport

T = TypeVar("T")

_SUBCLASS_CACHE: dict[type, type] = {}


def _guarded_subclass(base: type, invoke: Callable[..., Any]) -> type:
    """Build (once per base class) a subclass whose ``invoke`` is guarded."""
    cached = _SUBCLASS_CACHE.get(base)
    if cached is not None:
        return cached

    def _invoke(self: Any, input: Any, config: Any = None, **kwargs: Any) -> Any:
        return self.__add_invoke__(input, config, **kwargs)

    subclass = type(f"AddGuarded{base.__name__}", (base,), {"invoke": _invoke})
    _SUBCLASS_CACHE[base] = subclass
    return subclass


def wrap_add_tool(tool: T, options: GuardOptions, *, on_result: Callable[[GuardedCallResult], None] | None = None) -> T:
    """Wrap a LangChain tool so every call is delegated, bound, and receipted.

    ``options.transport`` defaults to invoking the wrapped tool, offering the
    ADD headers through LangChain's ``configurable`` channel.

    What this enforces locally, regardless of the service: authority is narrowed
    to one ability on one resource, the credential is scoped and expires with
    the call, and every attempt produces a signed receipt. What it cannot
    enforce alone: whether the *service* honours any of it. That requires the
    provider to verify.
    """
    if not hasattr(tool, "invoke") or not callable(tool.invoke):
        raise AddError(
            "ADAPTER_NOT_A_TOOL",
            "wrap_add_tool expects an object with an invoke() method, such as a LangChain tool",
        )

    resolved = options if options.transport is not None else replace(options, transport=tool_transport(tool))

    def add_invoke(input: Any, _config: Any = None, **_kwargs: Any) -> Any:
        result = guarded_call(input, resolved)
        if on_result is not None:
            on_result(result)
        return result.output

    subclass = _guarded_subclass(type(tool), add_invoke)

    # Copy first so wrapping never mutates the caller's tool, then re-class the
    # copy. Pydantic permits __class__ assignment even though it forbids
    # shadowing a method with an instance attribute.
    guarded = copy.copy(tool)
    try:
        guarded.__class__ = subclass
    except TypeError as error:
        raise AddError(
            "ADAPTER_UNWRAPPABLE",
            f"cannot wrap {type(tool).__name__}: {error}. Pass an explicit transport and call guarded_call directly.",
        ) from error

    # Stored via object.__setattr__ so Pydantic's field validation does not
    # reject an attribute that is not part of the tool's declared schema.
    object.__setattr__(guarded, "__add_invoke__", add_invoke)
    return guarded  # type: ignore[return-value]


__all__ = ["wrap_add_tool"]
