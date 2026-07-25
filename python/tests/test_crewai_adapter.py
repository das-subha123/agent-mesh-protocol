"""Tests for the CrewAI client-side adapter.

Verified against the real ``crewai`` package. The adapter imports nothing from
it, which is what keeps it free of version churn, but that is only safe if the
re-classed copy is still something CrewAI recognizes as a tool.
"""

from __future__ import annotations

from typing import Any, Type

import pytest

from agentmesh.core import AddError, create_signer, envelope_digest, generate_key_pair
from agentmesh.delegation import (
    InMemoryConsumptionLedger,
    InMemoryNonceStore,
    budget,
    decode_token,
    issue_delegation,
    verify_invocation,
)
from agentmesh.trust import InMemoryAttestationLedger
from agentmesh.adapters.crewai import (
    HEADER_DELEGATION,
    HEADER_INVOCATION,
    Budget,
    Enforcement,
    GuardOptions,
    TransportResponse,
    wrap_add_tool,
)

crewai_tools = pytest.importorskip("crewai.tools")
pydantic = pytest.importorskip("pydantic")

NOW = 1750000000
RESOURCE = "https://api.acme.example/invoices/42"

ACME = create_signer(generate_key_pair())  # provider and root authority
AGENT = create_signer(generate_key_pair())  # the CrewAI agent


class Args(pydantic.BaseModel):
    id: int


class ReadInvoice(crewai_tools.BaseTool):
    name: str = "read_invoice"
    description: str = "Reads an invoice by id."
    args_schema: Type[pydantic.BaseModel] = Args

    def _run(self, id: int) -> str:
        return f'{{"id": {id}, "total": 1999}}'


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
    def __init__(self, output: Any = "ok") -> None:
        self.seen: list[dict[str, Any]] = []
        self._output = output

    def __call__(self, request) -> TransportResponse:
        self.seen.append({"headers": dict(request.headers), "input": request.input})
        return TransportResponse(output=self._output, body=str(self._output))


def options(**overrides: Any) -> GuardOptions:
    base: dict[str, Any] = {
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
def test_wrapped_tool_is_still_a_crewai_basetool() -> None:
    guarded = wrap_add_tool(ReadInvoice(), options())
    # CrewAI's agent loop branches on this.
    assert isinstance(guarded, crewai_tools.BaseTool)
    assert isinstance(guarded, ReadInvoice)


def test_wrapped_tool_preserves_metadata() -> None:
    base = ReadInvoice()
    guarded = wrap_add_tool(base, options())
    assert guarded.name == base.name
    assert guarded.description == base.description
    assert guarded.args_schema is base.args_schema


def test_returns_output_unchanged_through_run() -> None:
    guarded = wrap_add_tool(
        ReadInvoice(), options(transport=None)
    )  # default transport calls the tool itself
    assert guarded.run(id=42) == '{"id": 42, "total": 1999}'


def test_wrapping_does_not_mutate_the_original() -> None:
    base = ReadInvoice()
    wrap_add_tool(base, options())
    # The unwrapped tool must still work on its own and mint nothing.
    assert base.run(id=7) == '{"id": 7, "total": 1999}'


def test_keyword_arguments_become_the_bound_input() -> None:
    recorder = Recorder()
    guarded = wrap_add_tool(ReadInvoice(), options(transport=recorder))
    guarded.run(id=42)

    # CrewAI's kwargs are collected into the single object the argument digest
    # is computed over.
    assert recorder.seen[0]["input"] == {"id": 42}


def test_produces_credentials_a_real_provider_accepts() -> None:
    recorder = Recorder()
    guarded = wrap_add_tool(ReadInvoice(), options(transport=recorder))
    guarded.run(id=42)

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


def test_narrows_authority_to_one_ability_on_one_resource() -> None:
    recorder = Recorder()
    guarded = wrap_add_tool(
        ReadInvoice(), options(transport=recorder, budget=Budget("USD", 5))
    )
    guarded.run(id=42)

    chain = decode_token(recorder.seen[0]["headers"][HEADER_DELEGATION])
    leaf = chain[-1]
    assert len(chain) == 2
    assert leaf["payload"]["can"] == ["invoice/read"]
    assert leaf["payload"]["on"] == RESOURCE
    assert any(
        c["type"] == "add/budget" and c["limitMinor"] == 5 for c in leaf["payload"]["caveats"]
    )


def test_derives_resource_from_the_arguments() -> None:
    recorder = Recorder()
    guarded = wrap_add_tool(
        ReadInvoice(),
        options(
            transport=recorder,
            resource=lambda a: f"https://api.acme.example/invoices/{a['id']}",
        ),
    )
    guarded.run(id=77)

    invocation = decode_token(recorder.seen[0]["headers"][HEADER_INVOCATION])
    assert invocation["payload"]["on"] == "https://api.acme.example/invoices/77"


def test_records_a_receipt_per_call() -> None:
    ledger = InMemoryAttestationLedger()
    guarded = wrap_add_tool(ReadInvoice(), options(ledger=ledger))

    guarded.run(id=1)
    guarded.run(id=2)

    entries = ledger.about(ACME.did)
    assert len(entries) == 2
    assert all(e.outcome == "success" for e in entries)


def test_records_a_receipt_when_the_tool_raises() -> None:
    ledger = InMemoryAttestationLedger()

    def failing(_request):
        raise RuntimeError("tool exploded")

    guarded = wrap_add_tool(ReadInvoice(), options(transport=failing, ledger=ledger))

    with pytest.raises(RuntimeError, match="tool exploded"):
        guarded.run(id=1)

    entries = ledger.about(ACME.did)
    assert len(entries) == 1
    assert entries[0].outcome == "failure"


def test_enforces_budget_across_calls() -> None:
    consumption = InMemoryConsumptionLedger()
    guarded = wrap_add_tool(
        ReadInvoice(),
        options(
            budget=Budget("USD", 60),
            enforce=Enforcement(trusted_roots=[ACME.did], consumption=consumption),
        ),
    )

    guarded.run(id=1)
    # 60 + 60 exceeds the 100 minor units this agent holds.
    with pytest.raises(AddError) as excinfo:
        guarded.run(id=2)
    assert excinfo.value.code == "DELEGATION_CAVEAT_FAILED"


def test_rejects_scale_suffix_masquerading_as_currency() -> None:
    guarded = wrap_add_tool(ReadInvoice(), options(budget=Budget("USD_MICROS", 5000)))
    with pytest.raises(AddError) as excinfo:
        guarded.run(id=1)
    assert excinfo.value.code == "ADAPTER_BUDGET_INVALID"


def test_refuses_positional_arguments() -> None:
    # A positional argument has no name, so it cannot be bound into a digest the
    # verifier could reproduce. Refusing beats signing something ambiguous.
    guarded = wrap_add_tool(ReadInvoice(), options())
    with pytest.raises(AddError) as excinfo:
        guarded._run(42)
    assert excinfo.value.code == "ADAPTER_POSITIONAL_ARGS"


def test_rejects_something_that_is_not_a_tool() -> None:
    with pytest.raises(AddError) as excinfo:
        wrap_add_tool(object(), options())
    assert excinfo.value.code == "ADAPTER_NOT_A_TOOL"
