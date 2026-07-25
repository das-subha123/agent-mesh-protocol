"""Tests for the Python provider-side ASGI middleware.

Driven through a real Starlette application with Starlette's TestClient, because
the things most likely to break — header casing, body replay after the digest
check, whether the acknowledgment survives a raising handler — only exist once a
real ASGI stack is in the loop.
"""

from __future__ import annotations

from typing import Any

import pytest

from agentmesh.core import create_signer, envelope_digest, generate_key_pair
from agentmesh.delegation import (
    InMemoryConsumptionLedger,
    InMemoryNonceStore,
    budget,
    decode_token,
    encode_token,
    issue_delegation,
    issue_invocation,
)
from agentmesh.trust import (
    InMemoryAttestationLedger,
    issue_receipt,
    verify_ack,
    verify_receipt,
)
from agentmesh.server import (
    HEADER_ACK,
    HEADER_RECEIPT,
    ProviderOptions,
    add_context,
    status_for_code,
)
from agentmesh.server.asgi import ADDVerificationMiddleware

starlette_applications = pytest.importorskip("starlette.applications")
starlette_responses = pytest.importorskip("starlette.responses")
starlette_routing = pytest.importorskip("starlette.routing")
starlette_testclient = pytest.importorskip("starlette.testclient")

NOW = 1750000000
RESOURCE = "https://api.acme.example/invoices/42"

ACME = create_signer(generate_key_pair())  # the service, and root authority
CLIENT = create_signer(generate_key_pair())
STRANGER = create_signer(generate_key_pair())


def chain_for(holder=CLIENT, caveats=None):
    return [
        issue_delegation(
            ACME,
            aud=holder.did,
            can=["invoice/read"],
            on="https://api.acme.example/invoices/*",
            caveats=caveats if caveats is not None else [budget("USD", 100)],
            iat=NOW,
            ttl_seconds=3600,
        )
    ]


def credentials(chain, args, signer=CLIENT, **overrides):
    invocation = issue_invocation(
        signer,
        aud=overrides.get("aud", ACME.did),
        cmd=overrides.get("cmd", "invoice/read"),
        on=overrides.get("on", RESOURCE),
        prf=envelope_digest(chain[-1]),
        args=args,
        iat=NOW + 10,
        ttl_seconds=60,
    )
    headers = {
        "x-agent-delegation": encode_token(chain),
        "x-agent-invocation": encode_token(invocation),
        "content-type": "application/json",
    }
    return invocation, headers


@pytest.fixture()
def app_state():
    state: dict[str, Any] = {"handler_calls": 0, "last_context": None}

    async def invoice(request):
        state["handler_calls"] += 1
        state["last_context"] = add_context(request)
        body = await request.json()
        return starlette_responses.JSONResponse({"ok": True, "id": body["id"]})

    async def boom(_request):
        raise RuntimeError("handler exploded")

    nonces = InMemoryNonceStore()
    consumption = InMemoryConsumptionLedger()

    app = starlette_applications.Starlette(
        routes=[
            starlette_routing.Route("/v1/invoice", invoice, methods=["POST"]),
            starlette_routing.Route("/v1/boom", boom, methods=["POST"]),
        ]
    )
    app.add_middleware(
        ADDVerificationMiddleware,
        options=ProviderOptions(
            signer=ACME,
            trusted_roots=[ACME.did],
            nonce_store=nonces,
            ledger=consumption,
            now=lambda: NOW + 15,
        ),
        auto_receipt=True,
    )

    state["app"] = app
    state["nonces"] = nonces
    state["consumption"] = consumption
    return state


@pytest.fixture()
def client(app_state):
    return starlette_testclient.TestClient(app_state["app"], raise_server_exceptions=False)


# ---------------------------------------------------------------------------
def test_status_mapping_separates_authn_from_authz() -> None:
    # Collapsing these would tell a caller to retry with fresh credentials when
    # no credential would help.
    assert status_for_code("SIGNATURE_INVALID") == 401
    assert status_for_code("INVOCATION_EXPIRED") == 401
    assert status_for_code("DELEGATION_ROOT_UNTRUSTED") == 403
    assert status_for_code("INVOCATION_ARGS_MISMATCH") == 403
    assert status_for_code("INVOCATION_REPLAYED") == 409


def test_rejects_request_without_credentials(client, app_state) -> None:
    response = client.post("/v1/invoice", json={"id": 42})

    assert response.status_code == 401
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["code"] == "ADD_CREDENTIALS_MISSING"
    assert app_state["handler_calls"] == 0


def test_admits_valid_request_and_exposes_context(client, app_state) -> None:
    args = {"id": 42}
    _, headers = credentials(chain_for(), args)

    response = client.post("/v1/invoice", json=args, headers=headers)

    assert response.status_code == 200
    assert response.json() == {"ok": True, "id": 42}
    assert app_state["handler_calls"] == 1

    context = app_state["last_context"]
    assert context.client_did == CLIENT.did
    assert context.root_did == ACME.did
    assert context.ability == "invoice/read"


def test_returns_verifiable_acknowledgment(client) -> None:
    args = {"id": 42}
    invocation, headers = credentials(chain_for(), args)

    response = client.post("/v1/invoice", json=args, headers=headers)

    ack_token = response.headers[HEADER_ACK]
    assert ack_token.startswith("add1.")

    ack = verify_ack(decode_token(ack_token), now=NOW + 20)
    assert ack.issuer == ACME.did
    assert ack.payload["inv"] == envelope_digest(invocation)
    assert ack.payload["aud"] == CLIENT.did


def test_acknowledges_even_when_handler_raises(client) -> None:
    args = {"id": 1}
    _, headers = credentials(chain_for(), args)

    response = client.post("/v1/boom", json=args, headers=headers)

    # The acknowledgment is attached before the handler runs precisely so a
    # failure still leaves the client able to evidence it.
    assert response.status_code >= 500
    assert response.headers[HEADER_ACK].startswith("add1.")


def test_receipt_grades_mutual_with_the_clients_own(client) -> None:
    args = {"id": 42}
    invocation, headers = credentials(chain_for(), args)

    response = client.post("/v1/invoice", json=args, headers=headers)

    provider_receipt = decode_token(response.headers[HEADER_RECEIPT])
    verified = verify_receipt(provider_receipt, now=NOW + 30)
    assert verified.issuer == ACME.did
    assert verified.payload["sub"] == CLIENT.did
    assert verified.payload["outcome"] == "success"

    client_receipt = issue_receipt(
        CLIENT,
        sub=ACME.did,
        inv=envelope_digest(invocation),
        cmd="invoice/read",
        on=RESOURCE,
        outcome="success",
        at=NOW + 20,
        iat=NOW + 20,
    )

    ledger = InMemoryAttestationLedger()
    ack = decode_token(response.headers[HEADER_ACK])
    for receipt in (client_receipt, provider_receipt):
        ledger.record(receipt, invocation=invocation, ack=ack, now=NOW + 40)

    entries = ledger.interaction(envelope_digest(invocation))
    assert len(entries) == 2
    assert all(entry.grade == "mutual" for entry in entries)


def test_refuses_body_that_does_not_match_signed_digest(client, app_state) -> None:
    _, headers = credentials(chain_for(), {"id": 42})

    # Signed for invoice 42, sent for invoice 99.
    response = client.post("/v1/invoice", json={"id": 99}, headers=headers)

    assert response.status_code == 403
    assert response.json()["code"] == "INVOCATION_ARGS_MISMATCH"
    assert app_state["handler_calls"] == 0


def test_refuses_replayed_invocation(client) -> None:
    args = {"id": 42}
    _, headers = credentials(chain_for(), args)

    assert client.post("/v1/invoice", json=args, headers=headers).status_code == 200

    replay = client.post("/v1/invoice", json=args, headers=headers)
    assert replay.status_code == 409
    assert replay.json()["code"] == "INVOCATION_REPLAYED"


def test_refuses_untrusted_root(client) -> None:
    rogue_root = create_signer(generate_key_pair())
    rogue_chain = [
        issue_delegation(
            rogue_root,
            aud=CLIENT.did,
            can=["invoice/read"],
            on="https://api.acme.example/invoices/*",
            iat=NOW,
            ttl_seconds=3600,
        )
    ]
    args = {"id": 42}
    _, headers = credentials(rogue_chain, args)

    response = client.post("/v1/invoice", json=args, headers=headers)
    assert response.status_code == 403
    assert response.json()["code"] == "DELEGATION_ROOT_UNTRUSTED"


def test_refuses_invocation_for_a_different_service(client) -> None:
    args = {"id": 42}
    _, headers = credentials(chain_for(), args, aud=STRANGER.did)

    response = client.post("/v1/invoice", json=args, headers=headers)
    assert response.status_code == 401
    assert response.json()["code"] == "INVOCATION_AUDIENCE_MISMATCH"


def test_refuses_invocation_not_signed_by_holder(client) -> None:
    args = {"id": 42}
    # The chain grants to CLIENT, but STRANGER signs the invocation.
    _, headers = credentials(chain_for(), args, signer=STRANGER)

    response = client.post("/v1/invoice", json=args, headers=headers)
    assert response.status_code == 401
    assert response.json()["code"] == "INVOCATION_HOLDER_MISMATCH"
