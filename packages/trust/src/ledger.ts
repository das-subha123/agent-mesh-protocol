/**
 * Attestation ledgers (ADD-TRUST-00 §7).
 *
 * Stores graded receipts and answers queries about a subject. Two rules do most
 * of the work: deduplicate by envelope digest, so a favourable receipt cannot
 * be resubmitted a thousand times; and refuse a second, differing receipt from
 * the same party for one interaction, so an account cannot be revised after
 * seeing the counterparty's.
 */

import { AddError } from '@agentmesh/core';

import {
  gradeInteraction,
  gradeReceipt,
  type BindingContext,
  type EvidenceGrade,
  type GradedReceipt,
  type InteractionGrade,
} from './grading.js';
import { verifyReceipt, type Outcome, type VerifiedReceipt } from './receipt.js';

export interface LedgerEntry {
  readonly receipt: VerifiedReceipt;
  readonly digest: string;
  readonly issuer: string;
  readonly subject: string;
  readonly inv: string;
  readonly outcome: Outcome;
  readonly at: number;
  /** Grade of this receipt alone, from the binding checks. */
  readonly ownGrade: EvidenceGrade;
  /** Grade of the whole interaction, which may be `mutual` or `disputed`. */
  readonly grade: EvidenceGrade;
}

export interface AboutFilter {
  /** Only receipts for this ability. */
  readonly cmd?: string;
  /** Only receipts concluded at or after this time. */
  readonly since?: number;
  /** Only receipts concluded at or before this time. */
  readonly until?: number;
}

export interface AttestationLedger {
  record(receipt: unknown, context?: BindingContext): Promise<LedgerEntry>;
  about(subject: string, filter?: AboutFilter): Promise<LedgerEntry[]>;
  interaction(invocationDigest: string): Promise<LedgerEntry[]>;
}

/** Reference {@link AttestationLedger} backed by `Map`s. */
export class InMemoryAttestationLedger implements AttestationLedger {
  readonly #byDigest = new Map<string, LedgerEntry>();
  readonly #byInvocation = new Map<string, string[]>();
  readonly #graded = new Map<string, GradedReceipt>();

  async record(value: unknown, context: BindingContext = {}): Promise<LedgerEntry> {
    const receipt = await verifyReceipt(value, {
      ...(context.now === undefined ? {} : { now: context.now }),
      // Receipts are historical records; a receipt from last year is not stale.
      clockSkewSeconds: context.clockSkewSeconds ?? Number.MAX_SAFE_INTEGER,
    });

    // §7.2: content addressing makes resubmission free to detect.
    const existing = this.#byDigest.get(receipt.digest);
    if (existing !== undefined) return existing;

    const graded = await gradeReceipt(receipt, context);
    const inv = receipt.payload.inv;

    // §7.3: a party gets one account of an interaction. Revising it after
    // seeing the counterparty's is exactly what dispute detection exists to
    // expose, so a differing second receipt is refused rather than stored.
    for (const digest of this.#byInvocation.get(inv) ?? []) {
      const prior = this.#byDigest.get(digest);
      if (prior !== undefined && prior.issuer === receipt.issuer) {
        throw new AddError(
          'RECEIPT_DUPLICATE_PARTY',
          `${receipt.issuer} has already filed a differing receipt for this interaction`,
          { issuer: receipt.issuer, inv },
        );
      }
    }

    this.#graded.set(receipt.digest, graded);
    this.#byInvocation.set(inv, [...(this.#byInvocation.get(inv) ?? []), receipt.digest]);

    const entry: LedgerEntry = {
      receipt,
      digest: receipt.digest,
      issuer: receipt.issuer,
      subject: receipt.payload.sub,
      inv,
      outcome: receipt.payload.outcome,
      at: receipt.payload.at,
      ownGrade: graded.grade,
      grade: graded.grade,
    };
    this.#byDigest.set(receipt.digest, entry);

    // Adding this receipt may have completed a mutual pair, or revealed a
    // dispute, so every entry for the interaction is regraded.
    this.#regrade(inv);
    return this.#byDigest.get(receipt.digest) as LedgerEntry;
  }

  #regrade(inv: string): void {
    const digests = this.#byInvocation.get(inv) ?? [];
    const graded = digests
      .map((digest) => this.#graded.get(digest))
      .filter((entry): entry is GradedReceipt => entry !== undefined);
    if (graded.length === 0) return;

    const resolved: InteractionGrade = gradeInteraction(graded);
    for (const digest of digests) {
      const entry = this.#byDigest.get(digest);
      if (entry === undefined) continue;
      // A disputed interaction overrides every individual grade; otherwise an
      // entry keeps its own grade unless the pair upgraded it to mutual.
      const grade: EvidenceGrade = resolved.disputed
        ? 'disputed'
        : resolved.grade === 'mutual'
          ? 'mutual'
          : entry.ownGrade;
      this.#byDigest.set(digest, { ...entry, grade });
    }
  }

  async about(subject: string, filter: AboutFilter = {}): Promise<LedgerEntry[]> {
    const matches = [...this.#byDigest.values()].filter((entry) => {
      if (entry.subject !== subject) return false;
      if (filter.cmd !== undefined && entry.receipt.payload.cmd !== filter.cmd) return false;
      if (filter.since !== undefined && entry.at < filter.since) return false;
      if (filter.until !== undefined && entry.at > filter.until) return false;
      return true;
    });
    // Deterministic order so two ledgers with the same contents agree.
    return matches.sort((a, b) => a.at - b.at || (a.digest < b.digest ? -1 : 1));
  }

  async interaction(invocationDigest: string): Promise<LedgerEntry[]> {
    const digests = this.#byInvocation.get(invocationDigest) ?? [];
    return digests
      .map((digest) => this.#byDigest.get(digest))
      .filter((entry): entry is LedgerEntry => entry !== undefined)
      .sort((a, b) => (a.digest < b.digest ? -1 : 1));
  }

  /** Test and operational helper: drop everything. */
  reset(): void {
    this.#byDigest.clear();
    this.#byInvocation.clear();
    this.#graded.clear();
  }
}
