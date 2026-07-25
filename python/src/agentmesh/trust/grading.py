"""Evidence grading (ADD-TRUST-00 §6).

The central operation of this layer is not "is this receipt valid?" but "how
much does this receipt establish?" A structurally valid receipt from an unknown
party who may never have contacted the subject establishes almost nothing; the
same receipt corroborated by the subject's own signature establishes a great
deal.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Sequence

from agentmesh.core import AddError, envelope_digest, verify_envelope
from agentmesh.delegation import INVOCATION_TYPE

from .receipt import VerifiedAck, VerifiedReceipt, verify_ack

EVIDENCE_GRADES = ("unattested", "bound", "acknowledged", "mutual", "disputed")
EvidenceGrade = Literal["unattested", "bound", "acknowledged", "mutual", "disputed"]

#: Ordering for the non-disputed grades, used to pick the stronger of two.
_GRADE_RANK: dict[str, int] = {
    "unattested": 0,
    "bound": 1,
    "acknowledged": 2,
    "mutual": 3,
    "disputed": -1,
}

_UNBOUNDED_SKEW = 2**53 - 1


@dataclass(frozen=True)
class InvocationFacts:
    digest: str
    #: The client: the invocation's issuer.
    client: str
    #: The provider: the invocation's audience.
    provider: str
    cmd: str
    on: str


def invocation_facts(value: object, *, now: int | None = None) -> InvocationFacts:
    """Extract the facts a receipt is graded against.

    Verifies the invocation envelope rather than trusting the caller's parse:
    the whole point of binding is that the invocation is independently checkable.
    """
    # An invocation is historical evidence here, so its own expiry is irrelevant
    # — we are asking "did this happen", not "may this be acted on now".
    verified = verify_envelope(
        value, expected_type=INVOCATION_TYPE, clock_skew_seconds=_UNBOUNDED_SKEW, now=now
    )
    payload = verified.payload
    provider = payload.get("aud")
    cmd = payload.get("cmd")
    on = payload.get("on")

    if not isinstance(provider, str) or not isinstance(cmd, str) or not isinstance(on, str):
        raise AddError("RECEIPT_INVOCATION_MISMATCH", "invocation payload is malformed")

    return InvocationFacts(
        digest=envelope_digest(verified.envelope),
        client=verified.envelope["iss"],
        provider=provider,
        cmd=cmd,
        on=on,
    )


@dataclass(frozen=True)
class GradedReceipt:
    receipt: VerifiedReceipt
    grade: EvidenceGrade
    facts: InvocationFacts | None = None
    ack: VerifiedAck | None = None
    role: Literal["client", "provider"] | None = None


def grade_receipt(
    receipt: VerifiedReceipt,
    *,
    invocation: object | None = None,
    ack: object | None = None,
    now: int | None = None,
) -> GradedReceipt:
    """Grade one receipt against an optional invocation and acknowledgment (§6.1).

    With no invocation supplied the grade is ``unattested`` — not because the
    receipt is suspect, but because nothing has been checked.
    """
    if invocation is None:
        return GradedReceipt(receipt=receipt, grade="unattested")

    facts = invocation_facts(invocation, now=now)
    payload = receipt.payload

    # Check 1: the receipt names this invocation.
    if payload["inv"] != facts.digest:
        raise AddError(
            "RECEIPT_INVOCATION_MISMATCH",
            'receipt "inv" does not match the supplied invocation',
            inv=payload["inv"],
            expected=facts.digest,
        )

    # Check 2: the issuer was actually a party to it.
    if receipt.issuer == facts.client:
        role: Literal["client", "provider"] = "client"
    elif receipt.issuer == facts.provider:
        role = "provider"
    else:
        raise AddError(
            "RECEIPT_NOT_A_PARTY",
            f"receipt issuer {receipt.issuer} is neither the client nor the provider "
            "of this invocation",
            issuer=receipt.issuer,
            client=facts.client,
            provider=facts.provider,
        )

    # Check 3: the subject is the opposing party.
    expected_subject = facts.provider if role == "client" else facts.client
    if payload["sub"] != expected_subject:
        raise AddError(
            "RECEIPT_SUBJECT_MISMATCH",
            f"receipt subject {payload['sub']} is not the opposing party ({expected_subject})",
            subject=payload["sub"],
            expected=expected_subject,
        )

    # Check 4: the scope matches what was actually invoked.
    if payload["cmd"] != facts.cmd or payload["on"] != facts.on:
        raise AddError(
            "RECEIPT_SCOPE_MISMATCH",
            "receipt cmd/on differ from the invocation",
            cmd=payload["cmd"],
            on=payload["on"],
        )

    # A provider's receipt is about the client, and the client signed the
    # invocation itself — so the subject's own signature already attests the
    # interaction, exactly as an acknowledgment does in the other direction.
    # A provider-supplied `ack` adds nothing here: it is the issuer's own
    # statement, not the subject's, so it is deliberately not consulted.
    if role == "provider":
        return GradedReceipt(receipt=receipt, grade="acknowledged", facts=facts, role=role)

    if ack is None:
        return GradedReceipt(receipt=receipt, grade="bound", facts=facts, role=role)

    # Check 5: the acknowledgment corroborates, and comes from the subject.
    verified_ack = verify_ack(ack, now=now)
    if verified_ack.issuer != payload["sub"]:
        raise AddError(
            "ACK_MISMATCH",
            f"acknowledgment is signed by {verified_ack.issuer}, "
            f"not by the receipt subject {payload['sub']}",
            ack_issuer=verified_ack.issuer,
            subject=payload["sub"],
        )
    if verified_ack.payload["inv"] != payload["inv"]:
        raise AddError(
            "ACK_MISMATCH",
            "acknowledgment names a different invocation",
            ack_inv=verified_ack.payload["inv"],
            receipt_inv=payload["inv"],
        )
    if payload.get("ack") is not None and payload["ack"] != verified_ack.digest:
        raise AddError(
            "ACK_MISMATCH",
            "receipt cites a different acknowledgment digest",
            cited=payload["ack"],
            supplied=verified_ack.digest,
        )

    return GradedReceipt(
        receipt=receipt, grade="acknowledged", facts=facts, ack=verified_ack, role=role
    )


def receipts_contradict(a: VerifiedReceipt, b: VerifiedReceipt) -> bool:
    """Do two receipts for the same invocation contradict? (§6.3)"""
    if a.payload["outcome"] != b.payload["outcome"]:
        return True
    response_a = a.payload.get("response")
    response_b = b.payload.get("response")
    return response_a is not None and response_b is not None and response_a != response_b


@dataclass(frozen=True)
class InteractionGrade:
    inv: str
    grade: EvidenceGrade
    disputed: bool
    issuers: list[str]


def grade_interaction(graded: Sequence[GradedReceipt]) -> InteractionGrade:
    """Resolve the grade of a whole interaction from every receipt filed for it.

    Two opposing-party receipts that agree upgrade both to ``mutual``; two that
    disagree mark the interaction ``disputed``, nullifying positive weight for
    either (§6.3). Nullification rather than penalty: deciding who lied needs an
    adjudicator, and this protocol has none.
    """
    if not graded:
        raise AddError("RECEIPT_MALFORMED", "cannot grade an interaction with no receipts")

    inv = graded[0].receipt.payload["inv"]
    issuers = list(dict.fromkeys(entry.receipt.issuer for entry in graded))

    best: EvidenceGrade = "unattested"
    for entry in graded:
        if _GRADE_RANK[entry.grade] > _GRADE_RANK[best]:
            best = entry.grade

    for i in range(len(graded)):
        for j in range(i + 1, len(graded)):
            a, b = graded[i], graded[j]
            if a.receipt.issuer == b.receipt.issuer:
                continue
            # Opposing parties: each is the other's subject.
            opposing = (
                a.receipt.payload["sub"] == b.receipt.issuer
                and b.receipt.payload["sub"] == a.receipt.issuer
            )
            if not opposing:
                continue
            if receipts_contradict(a.receipt, b.receipt):
                return InteractionGrade(inv=inv, grade="disputed", disputed=True, issuers=issuers)
            best = "mutual"

    return InteractionGrade(inv=inv, grade=best, disputed=False, issuers=issuers)


__all__ = [
    "EVIDENCE_GRADES",
    "EvidenceGrade",
    "GradedReceipt",
    "InteractionGrade",
    "InvocationFacts",
    "grade_interaction",
    "grade_receipt",
    "invocation_facts",
    "receipts_contradict",
]
