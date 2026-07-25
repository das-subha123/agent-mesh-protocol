"""Attestation ledgers (ADD-TRUST-00 §7).

Stores graded receipts and answers queries about a subject. Two rules do most of
the work: deduplicate by envelope digest, so a favourable receipt cannot be
resubmitted a thousand times; and refuse a second, differing receipt from the
same party for one interaction, so an account cannot be revised after seeing the
counterparty's.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, replace
from typing import Any, Protocol

from agentmesh.core import AddError

from .grading import EvidenceGrade, GradedReceipt, grade_interaction, grade_receipt
from .receipt import Outcome, VerifiedReceipt, verify_receipt


@dataclass(frozen=True)
class LedgerEntry:
    receipt: VerifiedReceipt
    digest: str
    issuer: str
    subject: str
    inv: str
    outcome: Outcome
    at: int
    #: Grade of this receipt alone, from the binding checks.
    own_grade: EvidenceGrade
    #: Grade of the whole interaction, which may be ``mutual`` or ``disputed``.
    grade: EvidenceGrade


class AttestationLedger(Protocol):
    def record(self, receipt: object, **context: Any) -> LedgerEntry: ...

    def about(self, subject: str, **filters: Any) -> list[LedgerEntry]: ...

    def interaction(self, invocation_digest: str) -> list[LedgerEntry]: ...


class InMemoryAttestationLedger:
    """Reference :class:`AttestationLedger` backed by dicts."""

    def __init__(self) -> None:
        self._by_digest: dict[str, LedgerEntry] = {}
        self._by_invocation: dict[str, list[str]] = {}
        self._graded: dict[str, GradedReceipt] = {}
        self._lock = threading.Lock()

    def record(
        self,
        value: object,
        *,
        invocation: object | None = None,
        ack: object | None = None,
        now: int | None = None,
    ) -> LedgerEntry:
        # Receipts are historical records; a receipt from last year is not stale.
        receipt = verify_receipt(value, now=now)

        with self._lock:
            # §7.2: content addressing makes resubmission free to detect.
            existing = self._by_digest.get(receipt.digest)
            if existing is not None:
                return existing

        graded = grade_receipt(receipt, invocation=invocation, ack=ack, now=now)
        inv = receipt.payload["inv"]

        with self._lock:
            existing = self._by_digest.get(receipt.digest)
            if existing is not None:
                return existing

            # §7.3: a party gets one account of an interaction. Revising it after
            # seeing the counterparty's is exactly what dispute detection exists
            # to expose, so a differing second receipt is refused.
            for digest in self._by_invocation.get(inv, []):
                prior = self._by_digest.get(digest)
                if prior is not None and prior.issuer == receipt.issuer:
                    raise AddError(
                        "RECEIPT_DUPLICATE_PARTY",
                        f"{receipt.issuer} has already filed a differing receipt for this interaction",
                        issuer=receipt.issuer,
                        inv=inv,
                    )

            self._graded[receipt.digest] = graded
            self._by_invocation.setdefault(inv, []).append(receipt.digest)
            self._by_digest[receipt.digest] = LedgerEntry(
                receipt=receipt,
                digest=receipt.digest,
                issuer=receipt.issuer,
                subject=receipt.payload["sub"],
                inv=inv,
                outcome=receipt.payload["outcome"],
                at=receipt.payload["at"],
                own_grade=graded.grade,
                grade=graded.grade,
            )

            # Adding this receipt may have completed a mutual pair, or revealed
            # a dispute, so every entry for the interaction is regraded.
            self._regrade(inv)
            return self._by_digest[receipt.digest]

    def _regrade(self, inv: str) -> None:
        digests = self._by_invocation.get(inv, [])
        graded = [self._graded[d] for d in digests if d in self._graded]
        if not graded:
            return

        resolved = grade_interaction(graded)
        for digest in digests:
            entry = self._by_digest.get(digest)
            if entry is None:
                continue
            # A disputed interaction overrides every individual grade; otherwise
            # an entry keeps its own grade unless the pair upgraded it to mutual.
            if resolved.disputed:
                grade: EvidenceGrade = "disputed"
            elif resolved.grade == "mutual":
                grade = "mutual"
            else:
                grade = entry.own_grade
            self._by_digest[digest] = replace(entry, grade=grade)

    def about(
        self,
        subject: str,
        *,
        cmd: str | None = None,
        since: int | None = None,
        until: int | None = None,
    ) -> list[LedgerEntry]:
        with self._lock:
            entries = list(self._by_digest.values())

        matches = [
            entry
            for entry in entries
            if entry.subject == subject
            and (cmd is None or entry.receipt.payload["cmd"] == cmd)
            and (since is None or entry.at >= since)
            and (until is None or entry.at <= until)
        ]
        # Deterministic order so two ledgers with the same contents agree.
        return sorted(matches, key=lambda entry: (entry.at, entry.digest))

    def interaction(self, invocation_digest: str) -> list[LedgerEntry]:
        with self._lock:
            digests = list(self._by_invocation.get(invocation_digest, []))
            entries = [self._by_digest[d] for d in digests if d in self._by_digest]
        return sorted(entries, key=lambda entry: entry.digest)

    def reset(self) -> None:
        """Test and operational helper: drop everything."""
        with self._lock:
            self._by_digest.clear()
            self._by_invocation.clear()
            self._graded.clear()


__all__ = ["AttestationLedger", "InMemoryAttestationLedger", "LedgerEntry"]
