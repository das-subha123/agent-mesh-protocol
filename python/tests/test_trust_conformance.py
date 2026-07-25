"""ADD-TRUST-00 conformance suite for the Python implementation.

Vector-driven assertions run against ``test-vectors/trust/``, shared with the
TypeScript implementation. Ledger behaviour — deduplication,
one-account-per-party, regrading when a counterparty files — cannot be expressed
as static vectors and is exercised as unit tests below.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentmesh.core import AddError, create_signer, key_pair_from_secret_key
from agentmesh.trust import (
    InMemoryAttestationLedger,
    ScoringPolicy,
    grade_receipt,
    issue_ack,
    issue_receipt,
    response_digest,
    score_subject,
    verify_receipt,
    weight_trusted_issuers,
    wilson_lower_bound,
)

VECTOR_DIR = Path(__file__).resolve().parents[2] / "test-vectors" / "trust"
BASE = 1750000000
NOW = BASE + 100


def load(name: str) -> dict[str, Any]:
    return json.loads((VECTOR_DIR / name).read_text(encoding="utf-8"))


def ids(vectors: list[dict[str, Any]]) -> list[str]:
    return [v.get("name", "?") for v in vectors]


RECEIPTS = load("receipt.json")
IDENTITIES = RECEIPTS["identities"]
INTERACTION = RECEIPTS["interaction"]
INVOCATION = INTERACTION["invocation"]
ACK = INTERACTION["ack"]


def signer_for(label: str):
    return create_signer(key_pair_from_secret_key(bytes.fromhex(IDENTITIES[label]["secretKeyHex"])))


CLIENT = signer_for("client")
PROVIDER = signer_for("provider")
STRANGER = signer_for("stranger")


# ---------------------------------------------------------------------------
# §8.2 Wilson lower bound
# ---------------------------------------------------------------------------
WILSON = load("wilson.json")


@pytest.mark.parametrize("vector", WILSON["vectors"], ids=ids(WILSON["vectors"]))
def test_wilson_lower_bound(vector: dict[str, Any]) -> None:
    actual = wilson_lower_bound(vector["successes"], vector["total"])
    assert abs(actual - vector["lowerBound"]) <= WILSON["tolerance"]


def test_wilson_ranks_by_evidence_not_just_rate() -> None:
    # All three are a 100% success rate; only the bound separates them.
    assert wilson_lower_bound(1, 1) < wilson_lower_bound(10, 10)
    assert wilson_lower_bound(10, 10) < wilson_lower_bound(1000, 1000)
    assert wilson_lower_bound(99, 100) > wilson_lower_bound(1, 1)


def test_wilson_stays_in_unit_interval() -> None:
    for n in range(1, 51):
        for s in range(n + 1):
            assert 0.0 <= wilson_lower_bound(s, n) <= 1.0


# ---------------------------------------------------------------------------
# §4.2 response digests
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "vector", RECEIPTS["responseDigests"], ids=ids(RECEIPTS["responseDigests"])
)
def test_response_digest(vector: dict[str, Any]) -> None:
    assert response_digest(vector["body"]) == vector["digest"]


def test_response_digest_distinguishes_bodies() -> None:
    assert response_digest("a") != response_digest("b")


def test_response_digest_accepts_bytes_and_text_identically() -> None:
    assert response_digest("abc") == response_digest(b"abc")


# ---------------------------------------------------------------------------
# §6 evidence grading
# ---------------------------------------------------------------------------
GRADING = load("grading.json")["vectors"]


@pytest.mark.parametrize("vector", GRADING, ids=ids(GRADING))
def test_evidence_grading(vector: dict[str, Any]) -> None:
    verified = verify_receipt(vector["receipt"], now=NOW)
    graded = grade_receipt(
        verified,
        invocation=INVOCATION if vector["withInvocation"] else None,
        ack=ACK if vector["withAck"] else None,
        now=NOW,
    )
    assert graded.grade == vector["expectedGrade"]
    if "expectedRole" in vector:
        assert graded.role == vector["expectedRole"]


INVALID = load("receipt-invalid.json")


@pytest.mark.parametrize("vector", INVALID["vectors"], ids=ids(INVALID["vectors"]))
def test_grading_rejects_uncorroborated(vector: dict[str, Any]) -> None:
    with pytest.raises(AddError) as excinfo:
        verified = verify_receipt(vector["receipt"], now=INVALID["verifyAtUnixSeconds"])
        grade_receipt(
            verified,
            invocation=INVOCATION if vector.get("withInvocation") else None,
            ack=vector.get("ack"),
            now=INVALID["verifyAtUnixSeconds"],
        )
    assert excinfo.value.code == vector["expectedError"]


def test_refuses_to_mint_self_attestation() -> None:
    with pytest.raises(AddError) as excinfo:
        issue_receipt(
            CLIENT,
            sub=CLIENT.did,
            inv=INTERACTION["invocationDigest"],
            cmd="invoice/read",
            on="https://api.acme.test/invoices/42",
            outcome="success",
            iat=BASE + 12,
        )
    assert excinfo.value.code == "RECEIPT_SELF_ATTESTED"


# ---------------------------------------------------------------------------
# §6.2-§6.3 mutual agreement and dispute nullification
# ---------------------------------------------------------------------------
DISPUTE = load("dispute.json")["vectors"]


@pytest.mark.parametrize("vector", DISPUTE, ids=ids(DISPUTE))
def test_mutual_and_dispute(vector: dict[str, Any]) -> None:
    ledger = InMemoryAttestationLedger()
    for receipt in vector["receipts"]:
        ledger.record(receipt, invocation=INVOCATION, ack=ACK, now=NOW)

    entries = ledger.interaction(INTERACTION["invocationDigest"])
    assert len(entries) == len(vector["expectedGrades"])
    for entry in entries:
        assert entry.grade in vector["expectedGrades"]
    assert any(e.grade == "disputed" for e in entries) is vector["expectedDisputed"]


# ---------------------------------------------------------------------------
# §8 scoring
# ---------------------------------------------------------------------------
SCORING = load("scoring.json")["vectors"]


@pytest.mark.parametrize("vector", SCORING, ids=ids(SCORING))
def test_scoring(vector: dict[str, Any]) -> None:
    ledger = InMemoryAttestationLedger()
    for receipt in vector["receipts"]:
        ledger.record(receipt, invocation=INVOCATION, ack=ACK, now=vector["now"])

    score = score_subject(
        vector["subject"],
        ledger.about(vector["subject"]),
        ScoringPolicy(issuer_weight=weight_trusted_issuers(vector["trustedIssuers"])),
        now=vector["now"],
    )
    expected = vector["expected"]
    assert score.verdict == expected["verdict"]
    assert score.observations == expected["observations"]
    assert score.disputed == expected["disputed"]
    if "successRate" in expected:
        assert score.success_rate == expected["successRate"]
    if "lowerBound" in expected:
        assert abs(score.lower_bound - expected["lowerBound"]) < 1e-9


def test_scoring_requires_explicit_policy() -> None:
    with pytest.raises(AddError) as excinfo:
        score_subject("did:key:z6MkX", [], None)  # type: ignore[arg-type]
    assert excinfo.value.code == "SCORING_POLICY_REQUIRED"


def test_newcomer_is_insufficient_evidence_not_a_low_score() -> None:
    score = score_subject(
        "did:key:z6MkNewcomer",
        [],
        ScoringPolicy(issuer_weight=weight_trusted_issuers([CLIENT.did])),
    )
    # "We do not know" must be distinguishable from "we know they are bad".
    assert score.verdict == "insufficient-evidence"
    assert score.lower_bound is None


# ---------------------------------------------------------------------------
# §7 ledger behaviour
# ---------------------------------------------------------------------------
@pytest.fixture()
def ledger() -> InMemoryAttestationLedger:
    return InMemoryAttestationLedger()


def record(ledger: InMemoryAttestationLedger, receipt: Any, now: int = NOW):
    return ledger.record(receipt, invocation=INVOCATION, ack=ACK, now=now)


def test_deduplicates_resubmitted_receipt(ledger: InMemoryAttestationLedger) -> None:
    for _ in range(3):
        record(ledger, INTERACTION["clientReceipt"])
    assert len(ledger.interaction(INTERACTION["invocationDigest"])) == 1


def test_refuses_differing_second_receipt_from_same_party(
    ledger: InMemoryAttestationLedger,
) -> None:
    record(ledger, INTERACTION["providerReceipt"])
    with pytest.raises(AddError) as excinfo:
        record(ledger, INTERACTION["providerDisputes"])
    assert excinfo.value.code == "RECEIPT_DUPLICATE_PARTY"


def test_upgrades_to_mutual_when_counterparty_agrees(ledger: InMemoryAttestationLedger) -> None:
    first = record(ledger, INTERACTION["clientReceipt"])
    assert first.grade == "acknowledged"

    record(ledger, INTERACTION["providerReceipt"])

    # Recording the counterparty must regrade the entry already stored.
    entries = ledger.interaction(INTERACTION["invocationDigest"])
    assert all(e.grade == "mutual" for e in entries)


def test_nullifies_both_sides_on_contradiction(ledger: InMemoryAttestationLedger) -> None:
    record(ledger, INTERACTION["clientReceipt"])
    record(ledger, INTERACTION["providerDisputes"])

    entries = ledger.interaction(INTERACTION["invocationDigest"])
    assert all(e.grade == "disputed" for e in entries)

    score = score_subject(
        PROVIDER.did,
        ledger.about(PROVIDER.did),
        ScoringPolicy(issuer_weight=lambda _issuer: 1.0),
        now=NOW,
    )
    assert score.verdict == "insufficient-evidence"
    assert score.disputed == 1


def test_filters_by_ability_and_time(ledger: InMemoryAttestationLedger) -> None:
    record(ledger, INTERACTION["clientReceipt"])

    assert len(ledger.about(PROVIDER.did, cmd="invoice/read")) == 1
    assert len(ledger.about(PROVIDER.did, cmd="invoice/write")) == 0
    assert len(ledger.about(PROVIDER.did, since=BASE)) == 1
    assert len(ledger.about(PROVIDER.did, since=BASE + 500)) == 0
    assert len(ledger.about(PROVIDER.did, until=BASE)) == 0


def test_rejects_forged_receipt_from_non_party(ledger: InMemoryAttestationLedger) -> None:
    forged = issue_receipt(
        STRANGER,
        sub=PROVIDER.did,
        inv=INTERACTION["invocationDigest"],
        cmd="invoice/read",
        on="https://api.acme.test/invoices/42",
        outcome="success",
        at=BASE + 12,
        iat=BASE + 12,
    )
    with pytest.raises(AddError) as excinfo:
        record(ledger, forged)
    assert excinfo.value.code == "RECEIPT_NOT_A_PARTY"


def test_historical_receipt_is_not_stale(ledger: InMemoryAttestationLedger) -> None:
    # Receipts are records, not credentials: age is not invalidity.
    entry = record(ledger, INTERACTION["clientReceipt"], now=BASE + 10_000_000)
    assert entry.outcome == "success"


# ---------------------------------------------------------------------------
# §3.1 acknowledgment timing
# ---------------------------------------------------------------------------
def test_ack_carries_no_outcome() -> None:
    ack = issue_ack(
        PROVIDER, inv=INTERACTION["invocationDigest"], aud=CLIENT.did, at=BASE + 11, iat=BASE + 11
    )
    # By construction it cannot be withheld selectively based on how the
    # interaction went: there is nowhere to record how it went.
    assert sorted(ack["payload"].keys()) == ["at", "aud", "inv"]


def test_ack_upgrades_fault_attestation_to_evidence() -> None:
    fault = verify_receipt(INTERACTION["faultNoAck"], now=NOW)

    without_ack = grade_receipt(fault, invocation=INVOCATION, now=NOW)
    assert without_ack.grade == "bound"

    with_ack = grade_receipt(fault, invocation=INVOCATION, ack=ACK, now=NOW)
    # The provider's own signature proves it accepted, so the absence of a
    # completion becomes evidence rather than an unfalsifiable claim.
    assert with_ack.grade == "acknowledged"
