"""``agentmesh.trust`` — ADD Protocol Layer 3: interaction receipts and attestation.

Turns discovery from blind risk into informed selection, by letting agents
produce a verifiable record of what actually happened.

Read ``spec/add-trust-00.md`` §9 before relying on this for anything. Receipts do
not prevent Sybil attacks, whitewashing, or collusion, and this package
deliberately produces no global reputation score — scoring requires an explicit
issuer weighting policy, because whom to believe is a property of the observer,
not of the network.
"""

from .grading import (
    EVIDENCE_GRADES,
    EvidenceGrade,
    GradedReceipt,
    InteractionGrade,
    InvocationFacts,
    grade_interaction,
    grade_receipt,
    invocation_facts,
    receipts_contradict,
)
from .ledger import AttestationLedger, InMemoryAttestationLedger, LedgerEntry
from .receipt import (
    ACK_TYPE,
    OUTCOMES,
    RECEIPT_TYPE,
    Outcome,
    VerifiedAck,
    VerifiedReceipt,
    assert_ack_payload,
    assert_receipt_payload,
    issue_ack,
    issue_receipt,
    response_digest,
    verify_ack,
    verify_receipt,
)
from .scoring import (
    DEFAULT_GRADE_WEIGHTS,
    ScoringPolicy,
    TrustScore,
    score_subject,
    weight_trusted_issuers,
    wilson_lower_bound,
)

__all__ = [
    "ACK_TYPE",
    "DEFAULT_GRADE_WEIGHTS",
    "EVIDENCE_GRADES",
    "OUTCOMES",
    "RECEIPT_TYPE",
    "AttestationLedger",
    "EvidenceGrade",
    "GradedReceipt",
    "InMemoryAttestationLedger",
    "InteractionGrade",
    "InvocationFacts",
    "LedgerEntry",
    "Outcome",
    "ScoringPolicy",
    "TrustScore",
    "VerifiedAck",
    "VerifiedReceipt",
    "assert_ack_payload",
    "assert_receipt_payload",
    "grade_interaction",
    "grade_receipt",
    "invocation_facts",
    "issue_ack",
    "issue_receipt",
    "receipts_contradict",
    "response_digest",
    "score_subject",
    "verify_ack",
    "verify_receipt",
    "weight_trusted_issuers",
    "wilson_lower_bound",
]
