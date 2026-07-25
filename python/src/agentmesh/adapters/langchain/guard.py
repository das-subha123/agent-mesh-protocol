"""The guarded call — framework-agnostic.

One function turns "call this service" into the full ADD client loop: narrow
authority down to this single call, bind the request to a key, carry the
credentials on the wire, and record what happened. Nothing here imports a
framework, so the same core backs the LangChain binding and any other that
follows.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from agentmesh.core import (
    AddError,
    Signer,
    create_signer,
    envelope_digest,
    generate_key_pair,
    now_seconds,
)
from agentmesh.delegation import (
    ConsumptionLedger,
    ConsumptionRequest,
    Spend,
    attenuate_delegation,
    budget as budget_caveat,
    decode_token,
    encode_token,
    issue_invocation,
    max_invocations,
    verify_chain,
)
from agentmesh.trust import (
    AttestationLedger,
    issue_receipt,
    response_digest,
    verify_ack,
)

#: Header carrying the delegation chain (ADD-DELEG-00 §6.3).
HEADER_DELEGATION = "X-Agent-Delegation"
#: Header carrying the invocation (ADD-DELEG-00 §6.3).
HEADER_INVOCATION = "X-Agent-Invocation"
#: Header carrying the provider's acknowledgment (ADD-TRUST-00 §7.3).
HEADER_ACK = "X-Agent-Ack"
#: Header carrying a receipt (ADD-TRUST-00 §7.3).
HEADER_RECEIPT = "X-Agent-Receipt"

_CURRENCY = re.compile(r"^[A-Z]{3}$")


@dataclass(frozen=True)
class Budget:
    """A per-call budget.

    Integer minor units of an ISO 4217 currency — ``$0.05`` is
    ``Budget("USD", 5)``. Floating point is refused at this boundary rather than
    deeper in, because binary floating point cannot represent decimal currency
    exactly and a signed authorization is the last place a rounding discrepancy
    belongs.
    """

    currency: str
    amount_minor: int


def budget_from_major(currency: str, amount: float, minor_per_major: int = 100) -> Budget:
    """Convert a major-unit amount to minor units, refusing inexact values."""
    scaled = amount * minor_per_major
    rounded = round(scaled)
    if abs(scaled - rounded) > 1e-9:
        raise AddError(
            "ADAPTER_BUDGET_INVALID",
            f"{amount} {currency} is not representable in minor units at 1/{minor_per_major}",
            amount=amount,
            minor_per_major=minor_per_major,
        )
    # Conversion happens here, at the boundary, so no float ever reaches an envelope.
    return Budget(currency=currency, amount_minor=int(rounded))


def _assert_budget(budget: Budget | None) -> None:
    if budget is None:
        return
    if not isinstance(budget.currency, str) or not _CURRENCY.match(budget.currency):
        raise AddError(
            "ADAPTER_BUDGET_INVALID",
            f"budget currency must be an ISO 4217 code matching [A-Z]{{3}}; got {budget.currency!r}. "
            'Scale suffixes such as "USD_MICROS" are not currencies — amount_minor is already '
            "in the currency's minor unit.",
            currency=budget.currency,
        )
    if isinstance(budget.amount_minor, bool) or not isinstance(budget.amount_minor, int) or budget.amount_minor < 0:
        raise AddError(
            "ADAPTER_BUDGET_INVALID",
            "budget amount_minor must be a non-negative integer in minor units "
            f"($0.05 is 5, not 0.05); got {budget.amount_minor!r}",
            amount_minor=str(budget.amount_minor),
        )


@dataclass(frozen=True)
class TransportRequest:
    #: The tool input, unchanged.
    input: Any
    #: ADD credentials to place on the outgoing request.
    headers: dict[str, str]
    ability: str
    resource: str
    #: DID the invocation is addressed to.
    provider: str


@dataclass(frozen=True)
class TransportResponse:
    #: Whatever the service returned; passed through to the caller.
    output: Any = None
    #: Response headers, read for ``X-Agent-Ack`` and ``X-Agent-Receipt``.
    headers: dict[str, str] | None = None
    #: Raw response bytes or text, digested into the receipt when supplied.
    body: str | bytes | None = None
    #: Amount actually charged, if the service reports one.
    settled: Budget | None = None


#: Performs the actual call. Supplied by the caller, because a wrapper cannot
#: reach inside an arbitrary tool's own network code to attach headers.
AddTransport = Callable[[TransportRequest], TransportResponse]


@dataclass(frozen=True)
class Enforcement:
    """Local enforcement of the parent chain's cumulative caveats."""

    trusted_roots: Sequence[str]
    consumption: ConsumptionLedger


@dataclass(frozen=True)
class GuardOptions:
    #: Identity of the calling agent.
    signer: Signer
    #: Delegation chain granting this agent its authority, root first.
    chain: list[dict[str, Any]]
    #: DID of the service being invoked.
    provider: str
    #: Ability this tool exercises.
    ability: str
    #: Concrete resource, or a callable deriving one from the tool input.
    resource: str | Callable[[Any], str]
    transport: AddTransport | None = None
    #: Per-call spend ceiling.
    budget: Budget | None = None
    #: Per-call invocation ceiling.
    max_calls: int = 1
    ttl_seconds: int = 60
    #: Mint a throwaway key per call instead of attenuating to this agent.
    #:
    #: Default ``False``. Scoping the credential does not require a new key —
    #: attenuating to self narrows the chain just as effectively. Turning this
    #: on buys unlinkability and costs the audit trail, because ADD-TRUST-00
    #: §6.1 requires a receipt's issuer to be a party to the invocation, so
    #: receipts are then signed by a key that vanishes after the call.
    ephemeral: bool = False
    #: Records this agent's own receipts.
    ledger: AttestationLedger | None = None
    #: Enforce the chain's cumulative caveats before calling.
    enforce: Enforcement | None = None
    #: Injected for deterministic tests.
    now: Callable[[], int] | None = None


@dataclass(frozen=True)
class GuardedCallResult:
    output: Any
    outcome: str
    invocation_digest: str
    #: The invocation envelope that was sent. Grading any receipt for this
    #: interaction requires it (ADD-TRUST-00 §6.1).
    invocation: dict[str, Any] | None = None
    #: The delegation chain that was sent, after narrowing.
    chain: list[dict[str, Any]] | None = None
    #: This agent's own receipt, always minted.
    receipt: dict[str, Any] = field(default_factory=dict)
    #: The provider's acknowledgment, when it returned one.
    ack: dict[str, Any] | None = None
    #: A receipt the provider returned, unverified and unrecorded here.
    provider_receipt: dict[str, Any] | None = None
    latency_ms: int = 0


def _header(headers: dict[str, str] | None, name: str) -> str | None:
    if not headers:
        return None
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


def _is_timeout(error: BaseException) -> bool:
    name = type(error).__name__
    return name in {"TimeoutError", "ReadTimeout", "ConnectTimeout"} or bool(
        re.search(r"timed?\s*out", str(error), re.IGNORECASE)
    )


def guarded_call(tool_input: Any, options: GuardOptions) -> GuardedCallResult:
    """Run one guarded call.

    A receipt is minted whether the call succeeds or fails: an agent that only
    records its successes builds a record that overstates its counterparties
    (ADD-TRUST-00 §3.1), and a failure the client can evidence is worth more
    than one it can only assert.
    """
    _assert_budget(options.budget)

    if options.transport is None:
        raise AddError("ADAPTER_NO_TRANSPORT", "a transport is required to perform the call")

    clock = options.now or now_seconds
    started_at = clock()
    resource = options.resource(tool_input) if callable(options.resource) else options.resource

    # Local enforcement, before anything leaves the process. Consuming the
    # budget here means a provider that ignores the caveat still cannot cause
    # this agent to overspend.
    if options.enforce is not None:
        grant = verify_chain(
            options.chain,
            trusted_roots=list(options.enforce.trusted_roots),
            ability=options.ability,
            resource=resource,
            ledger=options.enforce.consumption,
            now=started_at,
        )
        options.enforce.consumption.consume(
            grant.chain_id,
            ConsumptionRequest(
                invocations=1,
                spend=None
                if options.budget is None
                else Spend(options.budget.currency, options.budget.amount_minor),
            ),
            grant.limits,
        )

    caveats: list[dict[str, Any]] = []
    if options.budget is not None:
        caveats.append(budget_caveat(options.budget.currency, options.budget.amount_minor))
    caveats.append(max_invocations(options.max_calls))

    # Attenuating to self keeps this agent the holder, so it signs the
    # invocation and its receipts bind to it. With `ephemeral`, the throwaway
    # key becomes the holder and must therefore sign both.
    holder = create_signer(generate_key_pair()) if options.ephemeral else options.signer

    call_chain = attenuate_delegation(
        options.signer,
        options.chain,
        aud=holder.did,
        can=[options.ability],
        on=resource,
        caveats=caveats,
        iat=started_at,
        ttl_seconds=options.ttl_seconds,
    )

    invocation = issue_invocation(
        holder,
        aud=options.provider,
        cmd=options.ability,
        on=resource,
        prf=envelope_digest(call_chain[-1]),
        args=tool_input,
        iat=started_at,
        ttl_seconds=options.ttl_seconds,
    )
    invocation_digest = envelope_digest(invocation)

    headers = {
        HEADER_DELEGATION: encode_token(call_chain),
        HEADER_INVOCATION: encode_token(invocation),
    }

    response: TransportResponse | None = None
    outcome = "success"
    failure: BaseException | None = None

    try:
        response = options.transport(
            TransportRequest(
                input=tool_input,
                headers=headers,
                ability=options.ability,
                resource=resource,
                provider=options.provider,
            )
        )
    except BaseException as error:  # noqa: BLE001 - re-raised below
        # A thrown transport is a failed interaction, not a reason to skip the
        # record. Distinguish a timeout so the receipt says what happened.
        outcome = "timeout" if _is_timeout(error) else "failure"
        failure = error

    finished_at = clock()
    latency_ms = max(0, (finished_at - started_at) * 1000)

    # The provider's acknowledgment is what turns a failure report from an
    # assertion into evidence, so it is collected even on the failure path.
    ack: dict[str, Any] | None = None
    ack_token = _header(response.headers if response else None, HEADER_ACK)
    if ack_token is not None:
        try:
            decoded = decode_token(ack_token, 65536)
            verified = verify_ack(decoded, now=finished_at)
            # An acknowledgment for a different invocation is not ours to keep.
            ack = decoded if verified.payload["inv"] == invocation_digest else None
        except AddError:
            # A malformed acknowledgment costs us corroboration, not the call.
            ack = None

    provider_receipt: dict[str, Any] | None = None
    receipt_token = _header(response.headers if response else None, HEADER_RECEIPT)
    if receipt_token is not None:
        try:
            provider_receipt = decode_token(receipt_token, 65536)
        except AddError:
            provider_receipt = None

    digest = None if response is None or response.body is None else response_digest(response.body)

    # Signed by the invocation's signer, because a receipt whose issuer was not
    # a party to the interaction is refused (ADD-TRUST-00 §6.1).
    receipt = issue_receipt(
        holder,
        sub=options.provider,
        inv=invocation_digest,
        ack=None if ack is None else envelope_digest(ack),
        cmd=options.ability,
        on=resource,
        outcome=outcome,
        at=finished_at,
        latency_ms=latency_ms,
        response=digest,
        settled=None
        if response is None or response.settled is None
        else {"currency": response.settled.currency, "amountMinor": response.settled.amount_minor},
        chain=envelope_digest(options.chain[0]),
        iat=finished_at,
    )

    if options.ledger is not None:
        try:
            options.ledger.record(receipt, invocation=invocation, ack=ack, now=finished_at)
        except AddError:
            # Bookkeeping must never obscure why the call actually failed.
            if failure is None:
                raise

    if failure is not None:
        raise failure

    return GuardedCallResult(
        output=None if response is None else response.output,
        outcome=outcome,
        invocation_digest=invocation_digest,
        invocation=invocation,
        chain=call_chain,
        receipt=receipt,
        ack=ack,
        provider_receipt=provider_receipt,
        latency_ms=latency_ms,
    )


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
    "guarded_call",
]
