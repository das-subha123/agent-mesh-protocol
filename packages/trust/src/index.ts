/**
 * `@agentmesh/trust` — ADD Protocol Layer 3: interaction receipts and attestation.
 *
 * Turns discovery from blind risk into informed selection, by letting agents
 * produce a verifiable record of what actually happened.
 *
 * Read `spec/add-trust-00.md` §9 before relying on this for anything. Receipts
 * do not prevent Sybil attacks, whitewashing, or collusion, and this package
 * deliberately produces no global reputation score — scoring requires an
 * explicit issuer weighting policy, because whom to believe is a property of
 * the observer, not of the network.
 */

export {
  ACK_TYPE,
  OUTCOMES,
  RECEIPT_TYPE,
  assertAckPayload,
  assertReceiptPayload,
  issueAck,
  issueReceipt,
  responseDigest,
  verifyAck,
  verifyReceipt,
  type Ack,
  type AckPayload,
  type IssueAckOptions,
  type IssueReceiptOptions,
  type Outcome,
  type Receipt,
  type ReceiptPayload,
  type Settlement,
  type VerifiedAck,
  type VerifiedReceipt,
  type VerifyOptions,
} from './receipt.js';

export {
  EVIDENCE_GRADES,
  gradeInteraction,
  gradeReceipt,
  invocationFacts,
  receiptsContradict,
  type BindingContext,
  type EvidenceGrade,
  type GradedReceipt,
  type InteractionGrade,
  type InvocationFacts,
} from './grading.js';

export {
  InMemoryAttestationLedger,
  type AboutFilter,
  type AttestationLedger,
  type LedgerEntry,
} from './ledger.js';

export {
  DEFAULT_GRADE_WEIGHTS,
  scoreSubject,
  weightTrustedIssuers,
  wilsonLowerBound,
  type GradeWeights,
  type ScoringPolicy,
  type TrustScore,
} from './scoring.js';

/** Error codes added by ADD-TRUST-00 §10. */
export type TrustErrorCode =
  | 'RECEIPT_MALFORMED'
  | 'ACK_MALFORMED'
  | 'RECEIPT_SELF_ATTESTED'
  | 'RECEIPT_INVOCATION_MISMATCH'
  | 'RECEIPT_NOT_A_PARTY'
  | 'RECEIPT_SUBJECT_MISMATCH'
  | 'RECEIPT_SCOPE_MISMATCH'
  | 'ACK_MISMATCH'
  | 'RECEIPT_DUPLICATE_PARTY'
  | 'SCORING_POLICY_REQUIRED';
