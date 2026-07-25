/**
 * Reference scoring (ADD-TRUST-00 §8).
 *
 * **This whole module is policy, not protocol.** ADD defines an evidence
 * format; how much any given piece of evidence is worth is a judgement, and
 * reasonable deployments will disagree. It ships because a specification that
 * defines evidence without illustrating its use invites everyone to invent an
 * unsound aggregation independently.
 */

import { AddError } from '@agentmesh/core';

import type { EvidenceGrade } from './grading.js';
import type { LedgerEntry } from './ledger.js';

/** Weight applied to a receipt by how corroborated it is. */
export type GradeWeights = Readonly<Record<EvidenceGrade, number>>;

/**
 * Default grade weights.
 *
 * `unattested` is zero, not small: an uncorroborated receipt establishes that
 * someone signed a claim, and the interaction may never have occurred.
 * Disputed evidence is nullified (§6.3).
 */
export const DEFAULT_GRADE_WEIGHTS: GradeWeights = Object.freeze({
  unattested: 0,
  bound: 0.5,
  acknowledged: 1,
  mutual: 1,
  disputed: 0,
});

export interface ScoringPolicy {
  /**
   * Weight for a receipt's issuer, typically 0 for issuers the observer has no
   * reason to trust.
   *
   * **Required, with no default.** Reputation is a judgement about whom to
   * believe, and whom to believe is a property of the observer, not of the
   * network. An implementation that silently weighted every stranger at 1
   * would be trivially Sybil-gameable — see §9.1.
   */
  readonly issuerWeight: (issuer: string) => number;
  readonly gradeWeights?: GradeWeights;
  /** Exponential decay half-life for evidence age, in seconds. */
  readonly halfLifeSeconds?: number;
  /** Below this many counted observations, no score is reported. */
  readonly minObservations?: number;
  /** z for the Wilson interval. Defaults to 1.96 (95% confidence). */
  readonly z?: number;
}

export interface TrustScore {
  readonly subject: string;
  /** Receipts that carried non-zero weight. */
  readonly observations: number;
  /** Receipts considered but weighted to zero. */
  readonly ignored: number;
  /** Interactions whose receipts contradicted. */
  readonly disputed: number;
  /** Receipts excluded because the provider declined (§4.1). */
  readonly refused: number;
  readonly weightedSuccess: number;
  readonly weightedTotal: number;
  /** Point estimate. Reported for transparency; do not rank on it. */
  readonly successRate: number | undefined;
  /** Wilson lower bound at the configured confidence. Rank on this. */
  readonly lowerBound: number | undefined;
  readonly byGrade: Readonly<Record<EvidenceGrade, number>>;
  readonly verdict: 'insufficient-evidence' | 'scored';
}

/**
 * Lower bound of the Wilson score interval.
 *
 * A naive success rate makes 1-of-1 look perfect and ranks it above 998-of-1000.
 * This does not: 1-of-1 yields ≈0.008, 10-of-10 ≈0.72, 99-of-100 ≈0.95.
 * Confidence grows with evidence, which is exactly the property a point
 * estimate lacks.
 */
export function wilsonLowerBound(successes: number, total: number, z = 1.96): number {
  if (total <= 0) return 0;

  const p = successes / total;
  const z2 = z * z;
  const denominator = 1 + z2 / total;
  const centre = p + z2 / (2 * total);
  const margin = z * Math.sqrt((p * (1 - p) + z2 / (4 * total)) / total);

  const lower = (centre - margin) / denominator;
  // Clamp: floating point can push a bound a hair outside [0, 1].
  return Math.min(1, Math.max(0, lower));
}

/**
 * Aggregates ledger entries about one subject into a score.
 *
 * Returns `insufficient-evidence` rather than a low score when there is too
 * little to judge. "We do not know" and "we know they are bad" are different
 * conclusions, and conflating them punishes new entrants identically to bad
 * actors.
 */
export function scoreSubject(
  subject: string,
  entries: readonly LedgerEntry[],
  policy: ScoringPolicy,
  options: { readonly now?: number } = {},
): TrustScore {
  if (typeof policy?.issuerWeight !== 'function') {
    throw new AddError(
      'SCORING_POLICY_REQUIRED',
      'an explicit issuerWeight policy is required; scoring cannot default to trusting every issuer',
    );
  }

  const gradeWeights = policy.gradeWeights ?? DEFAULT_GRADE_WEIGHTS;
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const minObservations = policy.minObservations ?? 1;

  const byGrade: Record<EvidenceGrade, number> = {
    unattested: 0,
    bound: 0,
    acknowledged: 0,
    mutual: 0,
    disputed: 0,
  };

  let weightedSuccess = 0;
  let weightedTotal = 0;
  let observations = 0;
  let ignored = 0;
  let refused = 0;
  const disputedInteractions = new Set<string>();

  for (const entry of entries) {
    if (entry.subject !== subject) continue;
    byGrade[entry.grade] += 1;

    if (entry.grade === 'disputed') {
      disputedInteractions.add(entry.inv);
      ignored += 1;
      continue;
    }

    // A provider is entitled to decline; refusal is an availability signal, not
    // evidence of incompetence (§4.1).
    if (entry.outcome === 'refused') {
      refused += 1;
      continue;
    }

    const weight = policy.issuerWeight(entry.issuer) * gradeWeights[entry.grade] * decay(entry.at, now, policy.halfLifeSeconds);
    if (weight <= 0) {
      ignored += 1;
      continue;
    }

    observations += 1;
    weightedTotal += weight;
    if (entry.outcome === 'success') weightedSuccess += weight;
  }

  const scored = observations >= minObservations && weightedTotal > 0;

  return {
    subject,
    observations,
    ignored,
    disputed: disputedInteractions.size,
    refused,
    weightedSuccess,
    weightedTotal,
    successRate: scored ? weightedSuccess / weightedTotal : undefined,
    lowerBound: scored ? wilsonLowerBound(weightedSuccess, weightedTotal, policy.z ?? 1.96) : undefined,
    byGrade,
    verdict: scored ? 'scored' : 'insufficient-evidence',
  };
}

/**
 * Exponential decay by evidence age.
 *
 * Old evidence describes an agent that may no longer exist, so a long-retired
 * failure should not dominate and a good record should not be coasted on.
 */
function decay(at: number, now: number, halfLifeSeconds: number | undefined): number {
  if (halfLifeSeconds === undefined || halfLifeSeconds <= 0) return 1;
  const age = Math.max(0, now - at);
  return Math.pow(0.5, age / halfLifeSeconds);
}

/**
 * Builds an issuer weighting policy from an explicit allowlist.
 *
 * The common starting point: weight parties the observer has independent
 * reason to trust, and weight everyone else at zero.
 */
export function weightTrustedIssuers(
  trusted: Iterable<string>,
  weight = 1,
  unknownWeight = 0,
): (issuer: string) => number {
  const set = new Set(trusted);
  return (issuer: string) => (set.has(issuer) ? weight : unknownWeight);
}
