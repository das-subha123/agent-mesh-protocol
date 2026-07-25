"""Reference scoring (ADD-TRUST-00 §8).

**This whole module is policy, not protocol.** ADD defines an evidence format;
how much any given piece of evidence is worth is a judgement, and reasonable
deployments will disagree. It ships because a specification that defines
evidence without illustrating its use invites everyone to invent an unsound
aggregation independently.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

from agentmesh.core import AddError

from .grading import EvidenceGrade
from .ledger import LedgerEntry

#: Default grade weights.
#:
#: ``unattested`` is zero, not small: an uncorroborated receipt establishes that
#: someone signed a claim, and the interaction may never have occurred.
DEFAULT_GRADE_WEIGHTS: dict[str, float] = {
    "unattested": 0.0,
    "bound": 0.5,
    "acknowledged": 1.0,
    "mutual": 1.0,
    "disputed": 0.0,
}


@dataclass(frozen=True)
class ScoringPolicy:
    """How much to believe each piece of evidence.

    ``issuer_weight`` is required, with no default. Reputation is a judgement
    about whom to believe, and whom to believe is a property of the observer,
    not of the network. A policy that silently weighted every stranger at 1
    would be trivially Sybil-gameable — see §9.1.
    """

    issuer_weight: Callable[[str], float]
    grade_weights: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_GRADE_WEIGHTS))
    #: Exponential decay half-life for evidence age, in seconds.
    half_life_seconds: float | None = None
    #: Below this many counted observations, no score is reported.
    min_observations: int = 1
    #: z for the Wilson interval. 1.96 is 95% confidence.
    z: float = 1.96


@dataclass(frozen=True)
class TrustScore:
    subject: str
    observations: int
    ignored: int
    disputed: int
    refused: int
    weighted_success: float
    weighted_total: float
    #: Point estimate. Reported for transparency; do not rank on it.
    success_rate: float | None
    #: Wilson lower bound at the configured confidence. Rank on this.
    lower_bound: float | None
    by_grade: dict[str, int]
    verdict: str


def wilson_lower_bound(successes: float, total: float, z: float = 1.96) -> float:
    """Lower bound of the Wilson score interval.

    A naive success rate makes 1-of-1 look perfect and ranks it above
    998-of-1000. This does not: 1-of-1 yields ~0.21, 10-of-10 ~0.72, 99-of-100
    ~0.95. Confidence grows with evidence, which is the property a point
    estimate lacks.
    """
    if total <= 0:
        return 0.0

    p = successes / total
    z2 = z * z
    denominator = 1 + z2 / total
    centre = p + z2 / (2 * total)
    margin = z * math.sqrt((p * (1 - p) + z2 / (4 * total)) / total)

    lower = (centre - margin) / denominator
    # Clamp: floating point can push a bound a hair outside [0, 1].
    return min(1.0, max(0.0, lower))


def _decay(at: int, now: int, half_life_seconds: float | None) -> float:
    """Exponential decay by evidence age.

    Old evidence describes an agent that may no longer exist, so a long-retired
    failure should not dominate and a good record should not be coasted on.
    """
    if half_life_seconds is None or half_life_seconds <= 0:
        return 1.0
    age = max(0, now - at)
    return 0.5 ** (age / half_life_seconds)


def score_subject(
    subject: str,
    entries: Sequence[LedgerEntry],
    policy: ScoringPolicy,
    *,
    now: int | None = None,
) -> TrustScore:
    """Aggregate ledger entries about one subject into a score.

    Returns ``insufficient-evidence`` rather than a low score when there is too
    little to judge. "We do not know" and "we know they are bad" are different
    conclusions, and conflating them punishes new entrants identically to bad
    actors.
    """
    if policy is None or not callable(getattr(policy, "issuer_weight", None)):
        raise AddError(
            "SCORING_POLICY_REQUIRED",
            "an explicit issuer_weight policy is required; "
            "scoring cannot default to trusting every issuer",
        )

    current = int(time.time()) if now is None else now
    grade_weights = policy.grade_weights or DEFAULT_GRADE_WEIGHTS

    by_grade: dict[str, int] = {grade: 0 for grade in DEFAULT_GRADE_WEIGHTS}
    weighted_success = 0.0
    weighted_total = 0.0
    observations = 0
    ignored = 0
    refused = 0
    disputed_interactions: set[str] = set()

    for entry in entries:
        if entry.subject != subject:
            continue
        by_grade[entry.grade] = by_grade.get(entry.grade, 0) + 1

        if entry.grade == "disputed":
            disputed_interactions.add(entry.inv)
            ignored += 1
            continue

        # A provider is entitled to decline; refusal is an availability signal,
        # not evidence of incompetence (§4.1).
        if entry.outcome == "refused":
            refused += 1
            continue

        weight = (
            policy.issuer_weight(entry.issuer)
            * grade_weights.get(entry.grade, 0.0)
            * _decay(entry.at, current, policy.half_life_seconds)
        )
        if weight <= 0:
            ignored += 1
            continue

        observations += 1
        weighted_total += weight
        if entry.outcome == "success":
            weighted_success += weight

    scored = observations >= policy.min_observations and weighted_total > 0

    return TrustScore(
        subject=subject,
        observations=observations,
        ignored=ignored,
        disputed=len(disputed_interactions),
        refused=refused,
        weighted_success=weighted_success,
        weighted_total=weighted_total,
        success_rate=(weighted_success / weighted_total) if scored else None,
        lower_bound=wilson_lower_bound(weighted_success, weighted_total, policy.z) if scored else None,
        by_grade=by_grade,
        verdict="scored" if scored else "insufficient-evidence",
    )


def weight_trusted_issuers(
    trusted: Iterable[str], weight: float = 1.0, unknown_weight: float = 0.0
) -> Callable[[str], float]:
    """Build an issuer weighting policy from an explicit allowlist.

    The common starting point: weight parties the observer has independent
    reason to trust, and weight everyone else at zero.
    """
    allowed = set(trusted)
    return lambda issuer: weight if issuer in allowed else unknown_weight


__all__ = [
    "DEFAULT_GRADE_WEIGHTS",
    "ScoringPolicy",
    "TrustScore",
    "score_subject",
    "weight_trusted_issuers",
    "wilson_lower_bound",
]
