/**
 * Evidence grading (ADD-TRUST-00 §6).
 *
 * The central operation of this layer is not "is this receipt valid?" but "how
 * much does this receipt establish?" A structurally valid receipt from an
 * unknown party who may never have contacted the subject establishes almost
 * nothing; the same receipt corroborated by the subject's own signature
 * establishes a great deal.
 */

import { AddError, envelopeDigest, verifyEnvelope, type JsonValue } from '@agentmesh/core';
import { INVOCATION_TYPE } from '@agentmesh/delegation';

import { verifyAck, type VerifiedAck, type VerifiedReceipt } from './receipt.js';

/**
 * How much a receipt establishes, weakest first.
 *
 * `disputed` is not a rank but a state: it replaces whatever grade the receipts
 * would otherwise have held.
 */
export const EVIDENCE_GRADES = ['unattested', 'bound', 'acknowledged', 'mutual', 'disputed'] as const;
export type EvidenceGrade = (typeof EVIDENCE_GRADES)[number];

/** Ordering for the non-disputed grades, used to pick the stronger of two. */
const GRADE_RANK: Record<EvidenceGrade, number> = {
  unattested: 0,
  bound: 1,
  acknowledged: 2,
  mutual: 3,
  disputed: -1,
};

export interface InvocationFacts {
  readonly digest: string;
  /** The client: the invocation's issuer. */
  readonly client: string;
  /** The provider: the invocation's audience. */
  readonly provider: string;
  readonly cmd: string;
  readonly on: string;
}

/**
 * Extracts the facts a receipt is graded against.
 *
 * Verifies the invocation envelope rather than trusting the caller's parse:
 * the whole point of binding is that the invocation is independently checkable.
 */
export async function invocationFacts(
  value: unknown,
  options: { readonly now?: number; readonly clockSkewSeconds?: number } = {},
): Promise<InvocationFacts> {
  // An invocation is historical evidence, so its own `exp` is irrelevant here
  // and a generous skew is used: we are asking "did this happen", not "may this
  // be acted on now".
  const verified = await verifyEnvelope(value, {
    expectedType: INVOCATION_TYPE,
    clockSkewSeconds: options.clockSkewSeconds ?? Number.MAX_SAFE_INTEGER,
    ...(options.now === undefined ? {} : { now: options.now }),
  });

  const payload = verified.payload as Record<string, JsonValue>;
  const provider = payload['aud'];
  const cmd = payload['cmd'];
  const on = payload['on'];

  if (typeof provider !== 'string' || typeof cmd !== 'string' || typeof on !== 'string') {
    throw new AddError('RECEIPT_INVOCATION_MISMATCH', 'invocation payload is malformed');
  }

  return {
    digest: envelopeDigest(verified.envelope),
    client: verified.issuer,
    provider,
    cmd,
    on,
  };
}

export interface BindingContext {
  /** The invocation the receipt refers to. */
  readonly invocation?: unknown;
  /** The provider's acknowledgment, when the receipt cites one. */
  readonly ack?: unknown;
  readonly now?: number;
  readonly clockSkewSeconds?: number;
}

export interface GradedReceipt {
  readonly receipt: VerifiedReceipt;
  readonly grade: EvidenceGrade;
  /** Facts of the bound invocation, when one was supplied and checked. */
  readonly facts: InvocationFacts | undefined;
  /** The verified acknowledgment, when one corroborated the receipt. */
  readonly ack: VerifiedAck | undefined;
  /** Whether the issuer was the client or the provider of the interaction. */
  readonly role: 'client' | 'provider' | undefined;
}

/**
 * Grades one receipt against an optional invocation and acknowledgment (§6.1).
 *
 * With no invocation supplied the grade is `unattested` — not because the
 * receipt is suspect, but because nothing has been checked. Callers that hold
 * the invocation and omit it get a weaker grade than the evidence deserves.
 */
export async function gradeReceipt(
  receipt: VerifiedReceipt,
  context: BindingContext = {},
): Promise<GradedReceipt> {
  if (context.invocation === undefined) {
    return { receipt, grade: 'unattested', facts: undefined, ack: undefined, role: undefined };
  }

  const facts = await invocationFacts(context.invocation, {
    ...(context.now === undefined ? {} : { now: context.now }),
    ...(context.clockSkewSeconds === undefined ? {} : { clockSkewSeconds: context.clockSkewSeconds }),
  });
  const payload = receipt.payload;

  // Check 1: the receipt names this invocation.
  if (payload.inv !== facts.digest) {
    throw new AddError(
      'RECEIPT_INVOCATION_MISMATCH',
      'receipt "inv" does not match the supplied invocation',
      { inv: payload.inv, expected: facts.digest },
    );
  }

  // Check 2: the issuer was actually a party to it.
  const role =
    receipt.issuer === facts.client
      ? ('client' as const)
      : receipt.issuer === facts.provider
        ? ('provider' as const)
        : undefined;
  if (role === undefined) {
    throw new AddError(
      'RECEIPT_NOT_A_PARTY',
      `receipt issuer ${receipt.issuer} is neither the client nor the provider of this invocation`,
      { issuer: receipt.issuer, client: facts.client, provider: facts.provider },
    );
  }

  // Check 3: the subject is the opposing party.
  const expectedSubject = role === 'client' ? facts.provider : facts.client;
  if (payload.sub !== expectedSubject) {
    throw new AddError(
      'RECEIPT_SUBJECT_MISMATCH',
      `receipt subject ${payload.sub} is not the opposing party (${expectedSubject})`,
      { subject: payload.sub, expected: expectedSubject },
    );
  }

  // Check 4: the scope matches what was actually invoked.
  if (payload.cmd !== facts.cmd || payload.on !== facts.on) {
    throw new AddError(
      'RECEIPT_SCOPE_MISMATCH',
      'receipt cmd/on differ from the invocation',
      { cmd: payload.cmd, on: payload.on, expected: { cmd: facts.cmd, on: facts.on } },
    );
  }

  // A provider's receipt is about the client, and the client signed the
  // invocation itself — so the subject's own signature already attests the
  // interaction, exactly as an acknowledgment does in the other direction.
  // A provider-supplied `ack` adds nothing here: it is the issuer's own
  // statement, not the subject's, so it is deliberately not consulted.
  if (role === 'provider') {
    return { receipt, grade: 'acknowledged', facts, ack: undefined, role };
  }

  if (context.ack === undefined) {
    return { receipt, grade: 'bound', facts, ack: undefined, role };
  }

  // Check 5: the acknowledgment corroborates, and comes from the subject.
  const ack = await verifyAck(context.ack, {
    clockSkewSeconds: context.clockSkewSeconds ?? Number.MAX_SAFE_INTEGER,
    ...(context.now === undefined ? {} : { now: context.now }),
  });
  if (ack.issuer !== payload.sub) {
    throw new AddError(
      'ACK_MISMATCH',
      `acknowledgment is signed by ${ack.issuer}, not by the receipt subject ${payload.sub}`,
      { ackIssuer: ack.issuer, subject: payload.sub },
    );
  }
  if (ack.payload.inv !== payload.inv) {
    throw new AddError('ACK_MISMATCH', 'acknowledgment names a different invocation', {
      ackInv: ack.payload.inv,
      receiptInv: payload.inv,
    });
  }
  if (payload.ack !== undefined && payload.ack !== ack.digest) {
    throw new AddError('ACK_MISMATCH', 'receipt cites a different acknowledgment digest', {
      cited: payload.ack,
      supplied: ack.digest,
    });
  }

  return { receipt, grade: 'acknowledged', facts, ack, role };
}

/**
 * Do two receipts for the same invocation contradict? (§6.3)
 *
 * They contradict when opposing parties disagree about the outcome, or about
 * what was transmitted.
 */
export function receiptsContradict(a: VerifiedReceipt, b: VerifiedReceipt): boolean {
  if (a.payload.outcome !== b.payload.outcome) return true;
  if (
    a.payload.response !== undefined &&
    b.payload.response !== undefined &&
    a.payload.response !== b.payload.response
  ) {
    return true;
  }
  return false;
}

export interface InteractionGrade {
  readonly inv: string;
  readonly grade: EvidenceGrade;
  readonly disputed: boolean;
  /** Distinct issuers that filed a receipt for this interaction. */
  readonly issuers: readonly string[];
}

/**
 * Resolves the grade of a whole interaction from every receipt filed for it.
 *
 * Two opposing-party receipts that agree upgrade both to `mutual`; two that
 * disagree mark the interaction `disputed`, which nullifies positive weight for
 * either (§6.3). Nullification rather than penalty: deciding who lied needs an
 * adjudicator, and this protocol has none. What it can do is refuse to let a
 * contested interaction count in anyone's favour, which removes the incentive
 * to manufacture disputes.
 */
export function gradeInteraction(graded: readonly GradedReceipt[]): InteractionGrade {
  if (graded.length === 0) {
    throw new AddError('RECEIPT_MALFORMED', 'cannot grade an interaction with no receipts');
  }

  const inv = graded[0]!.receipt.payload.inv;
  const issuers = [...new Set(graded.map((entry) => entry.receipt.issuer))];

  let best: EvidenceGrade = 'unattested';
  for (const entry of graded) {
    if (GRADE_RANK[entry.grade] > GRADE_RANK[best]) best = entry.grade;
  }

  // Look for a pair filed by opposing parties.
  for (let i = 0; i < graded.length; i += 1) {
    for (let j = i + 1; j < graded.length; j += 1) {
      const a = graded[i]!;
      const b = graded[j]!;
      if (a.receipt.issuer === b.receipt.issuer) continue;

      // Opposing parties: each is the other's subject.
      const opposing =
        a.receipt.payload.sub === b.receipt.issuer && b.receipt.payload.sub === a.receipt.issuer;
      if (!opposing) continue;

      if (receiptsContradict(a.receipt, b.receipt)) {
        return { inv, grade: 'disputed', disputed: true, issuers };
      }
      best = 'mutual';
    }
  }

  return { inv, grade: best, disputed: false, issuers };
}
