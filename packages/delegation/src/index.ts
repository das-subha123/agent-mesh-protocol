/**
 * `@agentmesh/delegation` — ADD Protocol Layer 2: capability delegation.
 *
 * Lets an agent grant a strict subset of its own authority to another agent,
 * bounded in time, scope, and budget, verifiable offline by the service that
 * will honor it. Every link in a chain can only narrow what it received, and
 * that is enforced by construction rather than by policy.
 *
 * Specification: `spec/add-deleg-00.md`.
 */

export {
  assertAbility,
  assertResource,
  attenuatesAbilities,
  findAbilityEscalation,
  isConcreteAbility,
  isConcreteResource,
  permitsAbility,
  permitsResource,
} from './matching.js';

export {
  CAVEAT_BUDGET,
  CAVEAT_MAX_INVOCATIONS,
  DEFAULT_CAVEAT_REGISTRY,
  assertCaveats,
  budget,
  effectiveCaveats,
  extractLimits,
  hasStatefulCaveats,
  maxInvocations,
  withCaveatHandlers,
  type BudgetCaveat,
  type Caveat,
  type CaveatHandler,
  type CaveatRegistry,
  type ConsumptionLimits,
  type MaxInvocationsCaveat,
} from './caveats.js';

export {
  InMemoryConsumptionLedger,
  InMemoryNonceStore,
  type ConsumptionLedger,
  type ConsumptionRequest,
  type ConsumptionTotals,
  type NonceStore,
} from './ledger.js';

export {
  DELEGATION_TYPE,
  MIN_NONCE_BYTES,
  assertDelegationPayload,
  attenuateDelegation,
  issueDelegation,
  randomNonce,
  type Delegation,
  type DelegationChain,
  type DelegationPayload,
  type IssueDelegationOptions,
} from './delegation.js';

export {
  DEFAULT_MAX_CHAIN_LENGTH,
  DEFAULT_MAX_TOKEN_BYTES,
  MAX_ALLOWED_CHAIN_LENGTH,
  TOKEN_PREFIX,
  decodeToken,
  encodeToken,
  verifyChain,
  verifyChainToken,
  type EffectiveGrant,
  type VerifyChainOptions,
} from './chain.js';

export {
  INVOCATION_TYPE,
  argumentsDigest,
  issueInvocation,
  verifyInvocation,
  type Invocation,
  type InvocationPayload,
  type IssueInvocationOptions,
  type VerifiedInvocation,
  type VerifyInvocationOptions,
} from './invocation.js';

/** Error codes added by ADD-DELEG-00 §9. */
export type DelegErrorCode =
  | 'DELEGATION_MALFORMED'
  | 'DELEGATION_EXPIRED'
  | 'DELEGATION_NOT_YET_VALID'
  | 'DELEGATION_CHAIN_BROKEN'
  | 'DELEGATION_CHAIN_TOO_LONG'
  | 'DELEGATION_ESCALATION'
  | 'DELEGATION_ROOT_UNTRUSTED'
  | 'DELEGATION_CAVEAT_UNKNOWN'
  | 'DELEGATION_CAVEAT_FAILED'
  | 'DELEGATION_ABILITY_DENIED'
  | 'DELEGATION_RESOURCE_DENIED'
  | 'INVOCATION_MALFORMED'
  | 'INVOCATION_AUDIENCE_MISMATCH'
  | 'INVOCATION_HOLDER_MISMATCH'
  | 'INVOCATION_PROOF_MISMATCH'
  | 'INVOCATION_ARGS_MISMATCH'
  | 'INVOCATION_EXPIRED'
  | 'INVOCATION_REPLAYED';
