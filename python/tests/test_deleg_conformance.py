"""ADD-DELEG-00 conformance suite for the Python implementation.

Vector-driven assertions run against ``test-vectors/deleg/``, shared with the
TypeScript implementation. The stateful behaviors — replay rejection, budget
exhaustion, invocation counting — cannot be expressed as static vectors and are
exercised as unit tests below.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentmesh.core import AddError, create_signer, envelope_digest, key_pair_from_secret_key
from agentmesh.delegation import (
    DEFAULT_CAVEAT_REGISTRY,
    ConsumptionRequest,
    InMemoryConsumptionLedger,
    InMemoryNonceStore,
    Spend,
    arguments_digest,
    attenuate_delegation,
    budget,
    decode_token,
    effective_caveats,
    encode_token,
    extract_limits,
    issue_delegation,
    issue_invocation,
    max_invocations,
    permits_ability,
    permits_resource,
    verify_chain,
    verify_chain_token,
    verify_invocation,
)

VECTOR_DIR = Path(__file__).resolve().parents[2] / "test-vectors" / "deleg"


def load(name: str) -> dict[str, Any]:
    return json.loads((VECTOR_DIR / name).read_text(encoding="utf-8"))


def ids(vectors: list[dict[str, Any]]) -> list[str]:
    return [v.get("name") or f"{v['granted']} vs {v['requested']}" for v in vectors]


# ---------------------------------------------------------------------------
# §3.1 / §4.1 matching
# ---------------------------------------------------------------------------
MATCHING = load("matching.json")


@pytest.mark.parametrize("vector", MATCHING["abilities"], ids=ids(MATCHING["abilities"]))
def test_ability_matching(vector: dict[str, Any]) -> None:
    assert permits_ability(vector["granted"], vector["requested"]) is vector["permits"]


@pytest.mark.parametrize("vector", MATCHING["resources"], ids=ids(MATCHING["resources"]))
def test_resource_matching(vector: dict[str, Any]) -> None:
    assert permits_resource(vector["granted"], vector["requested"]) is vector["permits"]


# ---------------------------------------------------------------------------
# §5.2 caveat accumulation
# ---------------------------------------------------------------------------
CAVEATS = load("caveats.json")["vectors"]


@pytest.mark.parametrize("vector", CAVEATS, ids=ids(CAVEATS))
def test_caveat_accumulation(vector: dict[str, Any]) -> None:
    effective = effective_caveats(vector["perLink"], DEFAULT_CAVEAT_REGISTRY)
    assert effective == vector["effective"]

    limits = extract_limits(effective)
    assert limits.budgets == vector["limits"]["budgets"]
    assert limits.max_invocations == vector["limits"]["maxInvocations"]


# ---------------------------------------------------------------------------
# §7 chain verification
# ---------------------------------------------------------------------------
CHAIN = load("chain.json")
CHAIN_VECTORS = CHAIN["vectors"]
IDENTITIES = CHAIN["identities"]


def _chain_options(options: dict[str, Any]) -> dict[str, Any]:
    """Translate the vector's camelCase options into keyword arguments."""
    mapped = {
        "trusted_roots": options["trustedRoots"],
        "now": options["now"],
    }
    if "ability" in options:
        mapped["ability"] = options["ability"]
    if "resource" in options:
        mapped["resource"] = options["resource"]
    return mapped


@pytest.mark.parametrize("vector", CHAIN_VECTORS, ids=ids(CHAIN_VECTORS))
def test_chain_yields_expected_grant(vector: dict[str, Any]) -> None:
    grant = verify_chain(
        vector["chain"], ledger=InMemoryConsumptionLedger(), **_chain_options(vector["options"])
    )
    expected = vector["expectedGrant"]

    assert grant.chain_id == expected["chainId"]
    assert grant.proof == expected["proof"]
    assert grant.subject == expected["subject"]
    assert grant.holder == expected["holder"]
    assert grant.can == expected["can"]
    assert grant.on == expected["on"]
    assert grant.nbf == expected["nbf"]
    assert grant.exp == expected["exp"]
    assert grant.caveats == expected["caveats"]
    assert grant.limits.budgets == expected["limits"]["budgets"]
    assert grant.limits.max_invocations == expected["limits"]["maxInvocations"]


@pytest.mark.parametrize("vector", CHAIN_VECTORS, ids=ids(CHAIN_VECTORS))
def test_chain_verifies_through_token_form(vector: dict[str, Any]) -> None:
    grant = verify_chain_token(
        vector["token"], ledger=InMemoryConsumptionLedger(), **_chain_options(vector["options"])
    )
    assert grant.proof == vector["expectedGrant"]["proof"]


INVALID_CHAINS = load("chain-invalid.json")["vectors"]


@pytest.mark.parametrize("vector", INVALID_CHAINS, ids=ids(INVALID_CHAINS))
def test_chain_verification_rejects_invalid(vector: dict[str, Any]) -> None:
    ledger = None if vector.get("withoutLedger") else InMemoryConsumptionLedger()
    with pytest.raises(AddError) as excinfo:
        verify_chain(vector["chain"], ledger=ledger, **_chain_options(vector["options"]))
    assert excinfo.value.code == vector["expectedError"]


# ---------------------------------------------------------------------------
# §6.2 token serialization
# ---------------------------------------------------------------------------
TOKEN = load("token.json")


@pytest.mark.parametrize("vector", TOKEN["vectors"], ids=ids(TOKEN["vectors"]))
def test_token_encoding(vector: dict[str, Any]) -> None:
    assert encode_token(vector["value"]) == vector["token"]
    assert decode_token(vector["token"]) == vector["value"]


@pytest.mark.parametrize("vector", TOKEN["invalid"], ids=ids(TOKEN["invalid"]))
def test_token_rejects_invalid(vector: dict[str, Any]) -> None:
    with pytest.raises(AddError) as excinfo:
        decode_token(vector["token"])
    assert excinfo.value.code == vector["expectedError"]


def test_token_enforces_size_cap_before_decoding() -> None:
    with pytest.raises(AddError) as excinfo:
        decode_token("add1." + "A" * 9000)
    assert excinfo.value.code == "DELEGATION_MALFORMED"


# ---------------------------------------------------------------------------
# §8.1 argument digests
# ---------------------------------------------------------------------------
INVOCATION = load("invocation.json")


@pytest.mark.parametrize(
    "vector", INVOCATION["argumentsDigests"], ids=ids(INVOCATION["argumentsDigests"])
)
def test_arguments_digest(vector: dict[str, Any]) -> None:
    assert arguments_digest(vector["arguments"]) == vector["digest"]


def test_arguments_digest_is_independent_of_key_order() -> None:
    assert arguments_digest({"a": 1, "b": 2}) == arguments_digest({"b": 2, "a": 1})


def test_arguments_digest_distinguishes_different_arguments() -> None:
    assert arguments_digest({"id": 1}) != arguments_digest({"id": 2})


@pytest.mark.parametrize("vector", INVOCATION["vectors"], ids=ids(INVOCATION["vectors"]))
def test_invocation_verification(vector: dict[str, Any]) -> None:
    options = vector["options"]
    result = verify_invocation(
        vector["invocation"],
        vector["chain"],
        self_did=options["selfDid"],
        trusted_roots=options["trustedRoots"],
        now=options["now"],
        args=vector["arguments"],
        nonce_store=InMemoryNonceStore(),
        ledger=InMemoryConsumptionLedger(),
    )
    assert result.holder == vector["expected"]["holder"]
    assert result.cmd == vector["expected"]["cmd"]
    assert result.on == vector["expected"]["on"]


# ---------------------------------------------------------------------------
# Stateful and mint-time behavior, which static vectors cannot express.
# ---------------------------------------------------------------------------
def signer_for(label: str):
    return create_signer(key_pair_from_secret_key(bytes.fromhex(IDENTITIES[label]["secretKeyHex"])))


OWNER = signer_for("owner")
AGENT_A = signer_for("agent-a")
AGENT_B = signer_for("agent-b")
SERVICE = signer_for("service")
STRANGER = signer_for("stranger")

BASE = 1750000000
RESOURCE = "https://api.example.com/invoices/*"


def root_grant(caveats: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return issue_delegation(
        OWNER,
        aud=AGENT_A.did,
        can=["invoice/read", "invoice/list"],
        on=RESOURCE,
        iat=BASE,
        exp=BASE + 3600,
        caveats=caveats,
    )


class TestAttenuationAtMintTime:
    def test_extends_chain_when_signer_is_parent_audience(self) -> None:
        chain = attenuate_delegation(
            AGENT_A,
            [root_grant()],
            aud=AGENT_B.did,
            can=["invoice/read"],
            on="https://api.example.com/invoices/42",
            iat=BASE + 10,
            ttl_seconds=600,
        )
        assert len(chain) == 2

        grant = verify_chain(chain, trusted_roots=[OWNER.did], now=BASE + 20)
        assert grant.holder == AGENT_B.did
        assert grant.can == ["invoice/read"]

    def test_refuses_to_widen_abilities(self) -> None:
        with pytest.raises(AddError) as excinfo:
            attenuate_delegation(
                AGENT_A,
                [root_grant()],
                aud=AGENT_B.did,
                can=["invoice/delete"],
                on="https://api.example.com/invoices/42",
                iat=BASE + 10,
                ttl_seconds=600,
            )
        assert excinfo.value.code == "DELEGATION_ESCALATION"
        assert "invoice/delete" in str(excinfo.value)

    def test_refuses_to_widen_resources(self) -> None:
        with pytest.raises(AddError) as excinfo:
            attenuate_delegation(
                AGENT_A,
                [root_grant()],
                aud=AGENT_B.did,
                can=["invoice/read"],
                on="https://api.example.com/payroll/1",
                iat=BASE + 10,
                ttl_seconds=600,
            )
        assert excinfo.value.code == "DELEGATION_ESCALATION"

    def test_refuses_attenuation_by_anyone_but_the_parent_audience(self) -> None:
        with pytest.raises(AddError) as excinfo:
            attenuate_delegation(
                STRANGER,
                [root_grant()],
                aud=AGENT_B.did,
                can=["invoice/read"],
                on="https://api.example.com/invoices/42",
                iat=BASE + 10,
                ttl_seconds=600,
            )
        assert excinfo.value.code == "DELEGATION_CHAIN_BROKEN"

    @pytest.mark.parametrize("extra", [{}, {"exp": BASE + 60, "ttl_seconds": 60}])
    def test_requires_exactly_one_of_exp_or_ttl(self, extra: dict[str, Any]) -> None:
        with pytest.raises(AddError) as excinfo:
            issue_delegation(
                OWNER, aud=AGENT_A.did, can=["invoice/read"], on=RESOURCE, iat=BASE, **extra
            )
        assert excinfo.value.code == "DELEGATION_MALFORMED"


class TestStatefulCaveats:
    def setup_method(self) -> None:
        self.ledger = InMemoryConsumptionLedger()
        self.nonces = InMemoryNonceStore()

    def invoke(
        self, chain: list[dict[str, Any]], proof: str, spend: Spend | None = None
    ) -> Any:
        invocation = issue_invocation(
            AGENT_A,
            aud=SERVICE.did,
            cmd="invoice/read",
            on="https://api.example.com/invoices/42",
            prf=proof,
            iat=BASE + 30,
            ttl_seconds=60,
        )
        return verify_invocation(
            invocation,
            chain,
            self_did=SERVICE.did,
            trusted_roots=[OWNER.did],
            now=BASE + 40,
            nonce_store=self.nonces,
            ledger=self.ledger,
            consume=ConsumptionRequest(invocations=1, spend=spend),
        )

    def test_permits_spend_up_to_budget_then_refuses(self) -> None:
        root = root_grant([budget("USD", 500)])
        chain = [root]
        proof = envelope_digest(root)

        self.invoke(chain, proof, Spend("USD", 300))
        self.invoke(chain, proof, Spend("USD", 200))

        with pytest.raises(AddError) as excinfo:
            self.invoke(chain, proof, Spend("USD", 1))
        assert excinfo.value.code == "DELEGATION_CAVEAT_FAILED"

    def test_refuses_unauthorized_currency(self) -> None:
        root = root_grant([budget("USD", 500)])
        with pytest.raises(AddError) as excinfo:
            self.invoke([root], envelope_digest(root), Spend("EUR", 1))
        assert excinfo.value.code == "DELEGATION_CAVEAT_FAILED"

    def test_enforces_invocation_count_limit(self) -> None:
        root = root_grant([max_invocations(2)])
        chain = [root]
        proof = envelope_digest(root)

        self.invoke(chain, proof)
        self.invoke(chain, proof)

        with pytest.raises(AddError) as excinfo:
            self.invoke(chain, proof)
        assert excinfo.value.code == "DELEGATION_CAVEAT_FAILED"

    def test_budget_narrows_to_minimum_across_chain(self) -> None:
        chain = attenuate_delegation(
            AGENT_A,
            [root_grant([budget("USD", 500)])],
            aud=AGENT_B.did,
            can=["invoice/read"],
            on="https://api.example.com/invoices/42",
            iat=BASE + 10,
            ttl_seconds=600,
            caveats=[budget("USD", 100)],
        )
        grant = verify_chain(
            chain, trusted_roots=[OWNER.did], now=BASE + 20, ledger=InMemoryConsumptionLedger()
        )
        assert grant.limits.budgets["USD"] == 100

    def test_child_cannot_widen_budget(self) -> None:
        chain = attenuate_delegation(
            AGENT_A,
            [root_grant([budget("USD", 100)])],
            aud=AGENT_B.did,
            can=["invoice/read"],
            on="https://api.example.com/invoices/42",
            iat=BASE + 10,
            ttl_seconds=600,
            caveats=[budget("USD", 999999)],
        )
        grant = verify_chain(
            chain, trusted_roots=[OWNER.did], now=BASE + 20, ledger=InMemoryConsumptionLedger()
        )
        assert grant.limits.budgets["USD"] == 100


class TestInvocationBinding:
    def setup_method(self) -> None:
        self.nonces = InMemoryNonceStore()
        self.root = root_grant()
        self.chain = [self.root]
        self.proof = envelope_digest(self.root)

    def invocation(self, signer=AGENT_A, **overrides: Any) -> dict[str, Any]:
        options: dict[str, Any] = {
            "aud": SERVICE.did,
            "cmd": "invoice/read",
            "on": "https://api.example.com/invoices/42",
            "prf": self.proof,
            "iat": BASE + 30,
            "ttl_seconds": 60,
        }
        options.update(overrides)
        return issue_invocation(signer, **options)

    def verify(self, invocation: dict[str, Any], **overrides: Any) -> Any:
        options: dict[str, Any] = {
            "self_did": SERVICE.did,
            "trusted_roots": [OWNER.did],
            "now": BASE + 40,
            "nonce_store": self.nonces,
        }
        options.update(overrides)
        return verify_invocation(invocation, self.chain, **options)

    def test_accepts_well_formed_invocation(self) -> None:
        assert self.verify(self.invocation()).holder == AGENT_A.did

    def test_rejects_replayed_nonce(self) -> None:
        invocation = self.invocation()
        self.verify(invocation)
        with pytest.raises(AddError) as excinfo:
            self.verify(invocation)
        assert excinfo.value.code == "INVOCATION_REPLAYED"

    def test_does_not_burn_nonce_when_otherwise_rejected(self) -> None:
        invocation = self.invocation()

        with pytest.raises(AddError):
            self.verify(invocation, self_did=STRANGER.did)

        assert self.verify(invocation).holder == AGENT_A.did

    def test_rejects_invocation_for_another_service(self) -> None:
        with pytest.raises(AddError) as excinfo:
            self.verify(self.invocation(aud=STRANGER.did))
        assert excinfo.value.code == "INVOCATION_AUDIENCE_MISMATCH"

    def test_rejects_invocation_not_signed_by_holder(self) -> None:
        with pytest.raises(AddError) as excinfo:
            self.verify(self.invocation(signer=AGENT_B))
        assert excinfo.value.code == "INVOCATION_HOLDER_MISMATCH"

    def test_rejects_proof_naming_a_different_chain(self) -> None:
        other = root_grant([budget("USD", 1)])
        with pytest.raises(AddError) as excinfo:
            self.verify(self.invocation(prf=envelope_digest(other)))
        assert excinfo.value.code == "INVOCATION_PROOF_MISMATCH"

    def test_rejects_substituted_arguments(self) -> None:
        invocation = self.invocation(args={"invoiceId": 42})
        with pytest.raises(AddError) as excinfo:
            self.verify(invocation, args={"invoiceId": 99})
        assert excinfo.value.code == "INVOCATION_ARGS_MISMATCH"

    def test_rejects_bound_arguments_when_none_supplied(self) -> None:
        invocation = self.invocation(args={"invoiceId": 42})
        with pytest.raises(AddError) as excinfo:
            self.verify(invocation)
        assert excinfo.value.code == "INVOCATION_ARGS_MISMATCH"

    def test_rejects_expired_invocation(self) -> None:
        with pytest.raises(AddError) as excinfo:
            self.verify(self.invocation(), now=BASE + 1000)
        assert excinfo.value.code == "INVOCATION_EXPIRED"

    def test_rejects_overlong_invocation_lifetime(self) -> None:
        with pytest.raises(AddError) as excinfo:
            self.verify(self.invocation(ttl_seconds=100000))
        assert excinfo.value.code == "INVOCATION_MALFORMED"

    @pytest.mark.parametrize(
        "overrides",
        [{"cmd": "invoice/*"}, {"on": "https://api.example.com/*"}],
        ids=["wildcard cmd", "wildcard resource"],
    )
    def test_rejects_wildcards(self, overrides: dict[str, Any]) -> None:
        with pytest.raises(AddError) as excinfo:
            self.invocation(**overrides)
        assert excinfo.value.code == "INVOCATION_MALFORMED"

    def test_rejects_ungranted_ability(self) -> None:
        with pytest.raises(AddError) as excinfo:
            self.verify(self.invocation(cmd="invoice/delete"))
        assert excinfo.value.code == "DELEGATION_ABILITY_DENIED"

    def test_rejects_ungranted_resource(self) -> None:
        with pytest.raises(AddError) as excinfo:
            self.verify(self.invocation(on="https://api.example.com/payroll/1"))
        assert excinfo.value.code == "DELEGATION_RESOURCE_DENIED"
