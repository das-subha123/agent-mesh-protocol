"""Tests for the Python LangChain client-side adapter.

Mirrors the TypeScript suite, and includes verification against the real
``langchain-core``: the wrapper imports nothing from LangChain, which is what
keeps it free of version churn, but that is only safe if the re-classed copy is
still something LangChain recognizes as a tool.
"""

from __future__ import annotations

from typing import Any

import pytest

from agentmesh.core import AddError, create_signer, envelope_digest, generate_key_pair
from agentmesh.delegation import (
    InMemoryConsumptionLedger,
    InMemoryNonceStore,
    budget,
    decode_token,
    encode_token,
    issue_delegation,
    verify_invocation,
)
from agentmesh.trust import InMemoryAttestationLedger, issue_ack
from agentmesh.adapters.langchain import (
    HEADER_ACK,
    HEADER_DELEGATION,
    HEADER_INVOCATION,
    Budget,
    Enforcement,
    GuardOptions,
    TransportResponse,
    budget_from_major,
    guarded_call,
    wrap_add_tool,
)

langchain_tools = pytest.importorskip("langchain_core.tools")

NOW = 1750000000
RESOURCE = "https://api.acme.example/invoices/42"

ACME = create_signer(generate_key_pair())  # provider and root authority
AGENT = create_signer(generate_key_pair())  # the LangChain agent


def grant_chain(caveats=None):
    return [
        issue_delegation(
            ACME,
            aud=AGENT.did,
            can=["invoice/read"],
            on="https://api.acme.example/invoices/*",
            caveats=caveats if caveats is not None else [budget("USD", 100)],
            iat=NOW,
            ttl_seconds=3600,
        )
    ]


class Recorder:
    """Captures what the transport saw, so header plumbing can be asserted."""

    def __init__(self, output: Any = None) -> None:
        self.seen: list[dict[str, Any]] = []
        self._output = output if output is not None else {"ok": True}

    def __call__(self, request) -> TransportResponse:
        self.seen.append({"headers": dict(request.headers), "input": request.input})
        return TransportResponse(output=self._output, body='{"ok":true}')


def options(**overrides: Any) -> GuardOptions:
    base = {
        "signer": AGENT,
        "chain": grant_chain(),
        "provider": ACME.did,
        "ability": "invoice/read",
        "resource": RESOURCE,
        "transport": Recorder(),
        "now": lambda: NOW + 10,
    }
    base.update(overrides)
    return GuardOptions(**base)


# ---------------------------------------------------------------------------
# Budget handling
# ---------------------------------------------------------------------------
def test_rejects_scale_suffix_masquerading_as_currency() -> None:
    with pytest.raises(AddError) as excinfo:
        guarded_call({"id": 42}, options(budget=Budget("USD_MICROS", 5000)))
    assert excinfo.value.code == "ADAPTER_BUDGET_INVALID"


def test_rejects_fractional_amount() -> None:
    with pytest.raises(AddError) as excinfo:
        guarded_call({"id": 42}, options(budget=Budget("USD", 0.05)))
    assert excinfo.value.code == "ADAPTER_BUDGET_INVALID"


def test_converts_major_units_at_the_boundary() -> None:
    assert budget_from_major("USD", 0.05) == Budget("USD", 5)
    assert budget_from_major("USD", 12.34) == Budget("USD", 1234)


def test_refuses_inexact_major_amount() -> None:
    with pytest.raises(AddError) as excinfo:
        budget_from_major("USD", 0.005)
    assert excinfo.value.code == "ADAPTER_BUDGET_INVALID"


# ---------------------------------------------------------------------------
# Guarded call
# ---------------------------------------------------------------------------
def test_narrows_authority_to_one_ability_on_one_resource() -> None:
    recorder = Recorder()
    guarded_call({"id": 42}, options(transport=recorder, budget=Budget("USD", 5)))

    chain = decode_token(recorder.seen[0]["headers"][HEADER_DELEGATION])
    leaf = chain[-1]

    assert len(chain) == 2
    assert leaf["payload"]["can"] == ["invoice/read"]
    assert leaf["payload"]["on"] == RESOURCE
    assert any(
        c["type"] == "add/budget" and c["limitMinor"] == 5 for c in leaf["payload"]["caveats"]
    )


def test_agent_remains_holder_by_default() -> None:
    recorder = Recorder()
    guarded_call({"id": 42}, options(transport=recorder))
    invocation = decode_token(recorder.seen[0]["headers"][HEADER_INVOCATION])
    assert invocation["iss"] == AGENT.did


def test_ephemeral_mode_uses_a_throwaway_key() -> None:
    recorder = Recorder()
    guarded_call({"id": 42}, options(transport=recorder, ephemeral=True))

    invocation = decode_token(recorder.seen[0]["headers"][HEADER_INVOCATION])
    chain = decode_token(recorder.seen[0]["headers"][HEADER_DELEGATION])

    assert invocation["iss"] != AGENT.did
    # The invocation must be signed by the holder of the leaf delegation.
    assert invocation["iss"] == chain[-1]["payload"]["aud"]


def test_produces_credentials_a_real_provider_accepts() -> None:
    recorder = Recorder()
    guarded_call({"id": 42}, options(transport=recorder))

    result = verify_invocation(
        decode_token(recorder.seen[0]["headers"][HEADER_INVOCATION]),
        decode_token(recorder.seen[0]["headers"][HEADER_DELEGATION]),
        self_did=ACME.did,
        trusted_roots=[ACME.did],
        args={"id": 42},
        nonce_store=InMemoryNonceStore(),
        ledger=InMemoryConsumptionLedger(),
        now=NOW + 12,
    )
    assert result.cmd == "invoice/read"
    assert result.on == RESOURCE


def test_derives_resource_from_input() -> None:
    recorder = Recorder()
    guarded_call(
        {"id": 77},
        options(
            transport=recorder,
            resource=lambda i: f"https://api.acme.example/invoices/{i['id']}",
        ),
    )
    invocation = decode_token(recorder.seen[0]["headers"][HEADER_INVOCATION])
    assert invocation["payload"]["on"] == "https://api.acme.example/invoices/77"


def test_records_receipt_on_success() -> None:
    ledger = InMemoryAttestationLedger()
    result = guarded_call({"id": 42}, options(ledger=ledger))

    assert result.outcome == "success"
    entries = ledger.about(ACME.did)
    assert len(entries) == 1
    assert entries[0].outcome == "success"


def test_records_receipt_on_failure_then_reraises() -> None:
    ledger = InMemoryAttestationLedger()

    def failing(_request):
        raise RuntimeError("upstream exploded")

    with pytest.raises(RuntimeError, match="upstream exploded"):
        guarded_call({"id": 42}, options(transport=failing, ledger=ledger))

    # An agent that only records its successes builds a record that overstates
    # its counterparties.
    entries = ledger.about(ACME.did)
    assert len(entries) == 1
    assert entries[0].outcome == "failure"


def test_classifies_timeout() -> None:
    ledger = InMemoryAttestationLedger()

    def timing_out(_request):
        raise TimeoutError("the request timed out")

    with pytest.raises(TimeoutError):
        guarded_call({"id": 42}, options(transport=timing_out, ledger=ledger))

    assert ledger.about(ACME.did)[0].outcome == "timeout"


def test_captures_provider_acknowledgment() -> None:
    ledger = InMemoryAttestationLedger()

    def acking(request):
        invocation = decode_token(request.headers[HEADER_INVOCATION])
        ack = issue_ack(
            ACME,
            inv=envelope_digest(invocation),
            aud=invocation["iss"],
            at=NOW + 11,
            iat=NOW + 11,
        )
        return TransportResponse(
            output={"ok": True}, body='{"ok":true}', headers={HEADER_ACK: encode_token(ack)}
        )

    result = guarded_call({"id": 42}, options(transport=acking, ledger=ledger))

    assert result.ack is not None
    assert ledger.about(ACME.did)[0].receipt.payload.get("ack") is not None


def test_ignores_acknowledgment_for_a_different_invocation() -> None:
    def wrong_ack(_request):
        ack = issue_ack(
            ACME, inv="uSomeOtherInvocationDigest", aud=AGENT.did, at=NOW + 11, iat=NOW + 11
        )
        return TransportResponse(output={}, headers={HEADER_ACK: encode_token(ack)})

    result = guarded_call({"id": 42}, options(transport=wrong_ack))
    assert result.ack is None


# ---------------------------------------------------------------------------
# Local enforcement
# ---------------------------------------------------------------------------
def test_refuses_to_exceed_own_budget() -> None:
    chain = grant_chain([budget("USD", 10)])
    consumption = InMemoryConsumptionLedger()

    def call(amount_minor: int):
        return guarded_call(
            {"id": 42},
            options(
                chain=chain,
                budget=Budget("USD", amount_minor),
                enforce=Enforcement(trusted_roots=[ACME.did], consumption=consumption),
            ),
        )

    call(6)
    with pytest.raises(AddError) as excinfo:
        call(6)
    assert excinfo.value.code == "DELEGATION_CAVEAT_FAILED"


def test_refuses_ungranted_ability() -> None:
    consumption = InMemoryConsumptionLedger()
    with pytest.raises(AddError) as excinfo:
        guarded_call(
            {"id": 42},
            options(
                ability="invoice/delete",
                enforce=Enforcement(trusted_roots=[ACME.did], consumption=consumption),
            ),
        )
    assert excinfo.value.code == "DELEGATION_ABILITY_DENIED"


# ---------------------------------------------------------------------------
# Real langchain-core interoperability
# ---------------------------------------------------------------------------
def make_real_tool():
    def read_invoice(id: int) -> str:
        return f'{{"id": {id}, "total": 1999}}'

    return langchain_tools.StructuredTool.from_function(
        func=read_invoice, name="read_invoice", description="Reads an invoice by id."
    )


def passthrough(request) -> TransportResponse:
    return TransportResponse(output=f'{{"id": {request.input["id"]}, "total": 1999}}', body="ok")


def test_wrapped_tool_is_still_a_basetool() -> None:
    guarded = wrap_add_tool(make_real_tool(), options(transport=passthrough))
    # Agent executors and tool-binding code branch on these.
    assert isinstance(guarded, langchain_tools.BaseTool)
    assert isinstance(guarded, langchain_tools.StructuredTool)


def test_wrapped_tool_preserves_metadata() -> None:
    base = make_real_tool()
    guarded = wrap_add_tool(base, options(transport=passthrough))
    assert guarded.name == base.name
    assert guarded.description == base.description
    assert guarded.args_schema == base.args_schema


def test_wrapped_tool_returns_output_unchanged() -> None:
    guarded = wrap_add_tool(make_real_tool(), options(transport=passthrough))
    assert guarded.invoke({"id": 42}) == '{"id": 42, "total": 1999}'


def test_wrapping_does_not_mutate_the_original() -> None:
    base = make_real_tool()
    wrap_add_tool(base, options(transport=passthrough))
    # The unwrapped tool must still work on its own and mint nothing.
    assert base.invoke({"id": 7}) == '{"id": 7, "total": 1999}'


def test_default_transport_drives_the_real_tool() -> None:
    ledger = InMemoryAttestationLedger()
    guarded = wrap_add_tool(make_real_tool(), options(transport=None, ledger=ledger))

    assert guarded.invoke({"id": 5}) == '{"id": 5, "total": 1999}'
    entries = ledger.about(ACME.did)
    assert len(entries) == 1
    assert entries[0].outcome == "success"


def test_enforces_budget_across_real_tool_calls() -> None:
    consumption = InMemoryConsumptionLedger()
    guarded = wrap_add_tool(
        make_real_tool(),
        options(
            transport=passthrough,
            budget=Budget("USD", 60),
            enforce=Enforcement(trusted_roots=[ACME.did], consumption=consumption),
        ),
    )

    guarded.invoke({"id": 1})
    # 60 + 60 exceeds the 100 minor units this agent holds.
    with pytest.raises(AddError) as excinfo:
        guarded.invoke({"id": 2})
    assert excinfo.value.code == "DELEGATION_CAVEAT_FAILED"


def test_rejects_something_that_is_not_a_tool() -> None:
    with pytest.raises(AddError) as excinfo:
        wrap_add_tool(object(), options())
    assert excinfo.value.code == "ADAPTER_NOT_A_TOOL"
