"""The provider-side gate — framework-agnostic.

Everything a service must check before it acts on an agent's request, and
everything it must emit afterwards so the interaction leaves evidence. No
framework is imported here; the ASGI binding is a thin layer over this.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from agentmesh.core import AddError, Signer, envelope_digest, now_seconds
from agentmesh.delegation import (
    ConsumptionLedger,
    ConsumptionRequest,
    NonceStore,
    Spend,
    decode_token,
    encode_token,
    verify_invocation,
)
from agentmesh.trust import issue_ack, issue_receipt, response_digest

HEADER_DELEGATION = "x-agent-delegation"
HEADER_INVOCATION = "x-agent-invocation"
HEADER_ACK = "x-agent-ack"
HEADER_RECEIPT = "x-agent-receipt"

#: Largest credential this gate will parse, before any cryptographic work.
DEFAULT_MAX_TOKEN_BYTES = 16_384

_AUTHENTICATION_CODES = {
    "ADD_CREDENTIALS_MISSING",
    "SIGNATURE_INVALID",
    "ENVELOPE_MALFORMED",
    "ENVELOPE_VERSION_UNSUPPORTED",
    "ENVELOPE_TYPE_MISMATCH",
    "DID_MALFORMED",
    "DID_UNSUPPORTED_METHOD",
    "CLOCK_SKEW",
    "DELEGATION_MALFORMED",
    "DELEGATION_EXPIRED",
    "DELEGATION_NOT_YET_VALID",
    "INVOCATION_MALFORMED",
    "INVOCATION_EXPIRED",
    "INVOCATION_AUDIENCE_MISMATCH",
    "INVOCATION_HOLDER_MISMATCH",
    "INVOCATION_PROOF_MISMATCH",
}

_AUTHORIZATION_CODES = {
    "DELEGATION_ROOT_UNTRUSTED",
    "DELEGATION_ESCALATION",
    "DELEGATION_CHAIN_BROKEN",
    "DELEGATION_CHAIN_TOO_LONG",
    "DELEGATION_ABILITY_DENIED",
    "DELEGATION_RESOURCE_DENIED",
    "DELEGATION_CAVEAT_UNKNOWN",
    "DELEGATION_CAVEAT_FAILED",
    "INVOCATION_ARGS_MISMATCH",
}


def status_for_code(code: str) -> int:
    """Map a protocol error to an HTTP status.

    The split is deliberate: 401 means "I cannot establish who you are or that
    this credential is currently valid", 403 means "I know exactly who you are
    and you may not do this". Collapsing them would tell a caller to retry with
    fresh credentials when the real answer is that no credential would help.
    """
    if code in _AUTHENTICATION_CODES:
        return 401
    # Replay is its own condition: the credential was valid, and is now spent.
    if code == "INVOCATION_REPLAYED":
        return 409
    if code in _AUTHORIZATION_CODES:
        return 403
    return 400


def problem_for(error: BaseException) -> dict[str, Any]:
    """Build an RFC 7807 problem document."""
    code = getattr(error, "code", None) or "ADD_INTERNAL"
    status = status_for_code(code) if getattr(error, "code", None) else 500
    detail = str(error)
    if detail.startswith("["):
        detail = detail.split("] ", 1)[-1]

    return {
        "type": f"https://agentmesh.dev/problems/{code.lower().replace('_', '-')}",
        "title": code,
        "status": status,
        "detail": detail,
        "code": code,
    }


@dataclass(frozen=True)
class AddContext:
    #: DID of the agent that signed the invocation.
    client_did: str
    #: Root authority the chain descends from.
    root_did: str
    ability: str
    resource: str
    #: Digest of the invocation, for correlating receipts.
    invocation_digest: str
    invocation: Any
    chain: Any
    #: The acknowledgment minted at accept time, already encoded for the wire.
    ack_token: str
    ack: Any
    limits: dict[str, Any] = field(default_factory=dict)
    #: When verification completed, seconds since epoch.
    verified_at: int = 0


@dataclass(frozen=True)
class ProviderOptions:
    #: This service's identity. Signs acknowledgments and receipts.
    signer: Signer
    #: Roots this service accepts. Required, with no default — every guarantee
    #: in the delegation layer reduces to trusting ``chain[0]``.
    trusted_roots: Sequence[str]
    #: Replay protection. Required: signatures alone do not provide it.
    nonce_store: NonceStore
    #: Enforces budget and invocation-count caveats.
    ledger: ConsumptionLedger | None = None
    #: Restricts this endpoint to one ability, regardless of what the chain grants.
    ability: str | None = None
    #: Restricts this endpoint to one concrete resource.
    resource: str | None = None
    #: Consumption to record on a verified call.
    consume: ConsumptionRequest | None = None
    clock_skew_seconds: int = 60
    max_token_bytes: int = DEFAULT_MAX_TOKEN_BYTES
    #: Injected for deterministic tests.
    now: Any = None


def _header(headers: Mapping[str, str], name: str) -> str | None:
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


def verify_add_request(
    headers: Mapping[str, str], body: Any, options: ProviderOptions
) -> AddContext:
    """Verify an incoming request and mint the acknowledgment.

    The acknowledgment is created here, at accept time, and returned for the
    caller to attach immediately — **before** the handler runs. That ordering is
    the point (ADD-TRUST-00 §3.1): a provider that only signs after completing
    signs only what completed, so its record silently omits every timeout and
    crash, and a client's report of one stays unfalsifiable.
    """
    clock = options.now or now_seconds
    verified_at = clock()

    delegation_header = _header(headers, HEADER_DELEGATION)
    invocation_header = _header(headers, HEADER_INVOCATION)

    if delegation_header is None or invocation_header is None:
        raise AddError(
            "ADD_CREDENTIALS_MISSING",
            f"both {HEADER_DELEGATION} and {HEADER_INVOCATION} headers are required",
        )

    # Size is bounded before any parsing or cryptography, so an attacker cannot
    # choose how much work a rejected request costs (ADD-DELEG-00 §10.5).
    chain = decode_token(delegation_header, options.max_token_bytes)
    invocation = decode_token(invocation_header, options.max_token_bytes)

    kwargs: dict[str, Any] = {
        "self_did": options.signer.did,
        "trusted_roots": list(options.trusted_roots),
        "nonce_store": options.nonce_store,
        "args": body,
        "now": verified_at,
        "clock_skew_seconds": options.clock_skew_seconds,
    }
    if options.ledger is not None:
        kwargs["ledger"] = options.ledger
    if options.consume is not None:
        kwargs["consume"] = options.consume

    verified = verify_invocation(invocation, chain, **kwargs)

    # An endpoint may serve a narrower slice than the chain permits.
    if options.ability is not None and verified.cmd != options.ability:
        raise AddError(
            "DELEGATION_ABILITY_DENIED",
            f"this endpoint serves {options.ability}, not {verified.cmd}",
        )
    if options.resource is not None and verified.on != options.resource:
        raise AddError(
            "DELEGATION_RESOURCE_DENIED",
            f"this endpoint serves {options.resource}, not {verified.on}",
        )

    invocation_digest = envelope_digest(invocation)
    ack = issue_ack(
        options.signer,
        inv=invocation_digest,
        aud=verified.holder,
        at=verified_at,
        iat=verified_at,
    )

    return AddContext(
        client_did=verified.holder,
        root_did=verified.grant.subject,
        ability=verified.cmd,
        resource=verified.on,
        invocation_digest=invocation_digest,
        invocation=invocation,
        chain=chain,
        ack_token=encode_token(ack),
        ack=ack,
        limits={
            "budgets": dict(verified.grant.limits.budgets),
            "maxInvocations": verified.grant.limits.max_invocations,
        },
        verified_at=verified_at,
    )


def issue_provider_receipt(
    context: AddContext,
    options: ProviderOptions,
    *,
    outcome: str = "success",
    body: str | bytes | None = None,
    settled: dict[str, Any] | None = None,
    completed_at: int | None = None,
) -> tuple[dict[str, Any], str]:
    """Mint this provider's receipt once the handler has finished.

    Distinct from the acknowledgment on purpose: the acknowledgment says "I
    accepted this", the receipt says "here is how it went". A provider that
    emitted only the latter would never record its own failures.
    """
    clock = options.now or now_seconds
    finished = completed_at if completed_at is not None else clock()

    receipt = issue_receipt(
        options.signer,
        sub=context.client_did,
        inv=context.invocation_digest,
        cmd=context.ability,
        on=context.resource,
        outcome=outcome,
        at=finished,
        latency_ms=max(0, (finished - context.verified_at) * 1000),
        response=None if body is None else response_digest(body),
        settled=settled,
        iat=finished,
    )
    return receipt, encode_token(receipt)


__all__ = [
    "DEFAULT_MAX_TOKEN_BYTES",
    "HEADER_ACK",
    "HEADER_DELEGATION",
    "HEADER_INVOCATION",
    "HEADER_RECEIPT",
    "AddContext",
    "ProviderOptions",
    "issue_provider_receipt",
    "problem_for",
    "status_for_code",
    "verify_add_request",
]
