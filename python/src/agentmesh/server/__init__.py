"""``agentmesh.server`` — ADD Protocol provider-side middleware.

The enforcing half. The client adapter narrows what a call may do and records
what happened; none of that binds a service until the service checks. This is
the check.

Specification: ``spec/add-deleg-00.md`` §7–§8, ``spec/add-trust-00.md`` §3, §7.3.
"""

from .asgi import ADDVerificationMiddleware, add_context
from .verify import (
    DEFAULT_MAX_TOKEN_BYTES,
    HEADER_ACK,
    HEADER_DELEGATION,
    HEADER_INVOCATION,
    HEADER_RECEIPT,
    AddContext,
    ProviderOptions,
    issue_provider_receipt,
    problem_for,
    status_for_code,
    verify_add_request,
)

__all__ = [
    "DEFAULT_MAX_TOKEN_BYTES",
    "HEADER_ACK",
    "HEADER_DELEGATION",
    "HEADER_INVOCATION",
    "HEADER_RECEIPT",
    "ADDVerificationMiddleware",
    "AddContext",
    "ProviderOptions",
    "add_context",
    "issue_provider_receipt",
    "problem_for",
    "status_for_code",
    "verify_add_request",
]
