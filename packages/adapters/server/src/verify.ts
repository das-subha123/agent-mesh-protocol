/**
 * The provider-side gate — framework-agnostic.
 *
 * Everything a service must check before it acts on an agent's request, and
 * everything it must emit afterwards so the interaction leaves evidence. No
 * framework is imported here; the Express, Node, and fetch bindings are thin
 * layers over this.
 */

import { AddError, envelopeDigest, isAddError, nowSeconds, type Signer } from '@agentmesh/core';
import {
  decodeToken,
  encodeToken,
  verifyInvocation,
  type ConsumptionLedger,
  type NonceStore,
} from '@agentmesh/delegation';
import { issueAck, issueReceipt, responseDigest, type Outcome } from '@agentmesh/trust';

export const HEADER_DELEGATION = 'x-agent-delegation';
export const HEADER_INVOCATION = 'x-agent-invocation';
export const HEADER_ACK = 'X-Agent-Ack';
export const HEADER_RECEIPT = 'X-Agent-Receipt';

/** Largest credential this gate will parse, before any cryptographic work. */
export const DEFAULT_MAX_TOKEN_BYTES = 16_384;

export interface AddContext {
  /** DID of the agent that signed the invocation. */
  readonly clientDid: string;
  /** Root authority the chain descends from. */
  readonly rootDid: string;
  readonly ability: string;
  readonly resource: string;
  /** Digest of the invocation, for correlating receipts. */
  readonly invocationDigest: string;
  /** The verified invocation envelope. */
  readonly invocation: unknown;
  /** The verified delegation chain. */
  readonly chain: unknown;
  /** The acknowledgment minted at accept time, already encoded for the wire. */
  readonly ackToken: string;
  readonly ack: unknown;
  /** Effective caveat limits the chain imposes. */
  readonly limits: { budgets: Record<string, number>; maxInvocations: number | undefined };
  /** When verification completed, seconds since epoch. */
  readonly verifiedAt: number;
}

export interface ProviderOptions {
  /** This service's identity. Signs acknowledgments and receipts. */
  readonly signer: Signer;
  /**
   * Roots this service accepts. Required, with no default — every guarantee in
   * the delegation layer reduces to trusting `chain[0]`, and a default that
   * accepted any root would mean no security at all (ADD-DELEG-00 §10.3).
   */
  readonly trustedRoots: readonly string[];
  /** Replay protection. Required: signatures alone do not provide it. */
  readonly nonceStore: NonceStore;
  /** Enforces budget and invocation-count caveats. */
  readonly ledger?: ConsumptionLedger | undefined;
  /** Restricts this endpoint to one ability, regardless of what the chain grants. */
  readonly ability?: string | undefined;
  /** Derives the concrete resource this request targets. */
  readonly resource?: string | undefined;
  /** Consumption to record on a verified call. */
  readonly consume?:
    | { readonly invocations?: number; readonly spend?: { currency: string; amountMinor: number } }
    | undefined;
  readonly clockSkewSeconds?: number | undefined;
  readonly maxTokenBytes?: number | undefined;
  /** Injected for deterministic tests. */
  readonly now?: (() => number) | undefined;
}

export interface AddRequest {
  /** Header lookup. Names are matched case-insensitively by the caller. */
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  /** Parsed request body, checked against the invocation's argument digest. */
  readonly body: unknown;
}

/** RFC 7807 problem detail, the shape returned on every rejection. */
export interface ProblemDetail {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  /** The ADD error code, so a client can branch programmatically. */
  readonly code: string;
}

function header(request: AddRequest, name: string): string | undefined {
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(request.headers)) {
    if (key.toLowerCase() !== wanted) continue;
    return Array.isArray(value) ? value[0] : value;
  }
  return undefined;
}

/**
 * Maps a protocol error to an HTTP status.
 *
 * The split is deliberate: 401 means "I cannot establish who you are or that
 * this credential is currently valid", 403 means "I know exactly who you are
 * and you may not do this". Collapsing them would tell a caller to retry with
 * fresh credentials when the real answer is that no credential would help.
 */
export function statusForCode(code: string): number {
  switch (code) {
    // Authentication: absent, malformed, forged, or expired credentials.
    case 'ADD_CREDENTIALS_MISSING':
    case 'SIGNATURE_INVALID':
    case 'ENVELOPE_MALFORMED':
    case 'ENVELOPE_VERSION_UNSUPPORTED':
    case 'ENVELOPE_TYPE_MISMATCH':
    case 'DID_MALFORMED':
    case 'DID_UNSUPPORTED_METHOD':
    case 'CLOCK_SKEW':
    case 'DELEGATION_MALFORMED':
    case 'DELEGATION_EXPIRED':
    case 'DELEGATION_NOT_YET_VALID':
    case 'INVOCATION_MALFORMED':
    case 'INVOCATION_EXPIRED':
    case 'INVOCATION_AUDIENCE_MISMATCH':
    case 'INVOCATION_HOLDER_MISMATCH':
    case 'INVOCATION_PROOF_MISMATCH':
      return 401;

    // Replay is its own condition: the credential was valid, and is now spent.
    case 'INVOCATION_REPLAYED':
      return 409;

    // Authorization: the caller is known and is asking for too much.
    case 'DELEGATION_ROOT_UNTRUSTED':
    case 'DELEGATION_ESCALATION':
    case 'DELEGATION_CHAIN_BROKEN':
    case 'DELEGATION_CHAIN_TOO_LONG':
    case 'DELEGATION_ABILITY_DENIED':
    case 'DELEGATION_RESOURCE_DENIED':
    case 'DELEGATION_CAVEAT_UNKNOWN':
    case 'DELEGATION_CAVEAT_FAILED':
    case 'INVOCATION_ARGS_MISMATCH':
      return 403;

    default:
      return 400;
  }
}

export function problemFor(error: unknown): ProblemDetail {
  const code = isAddError(error) ? error.code : 'ADD_INTERNAL';
  const status = isAddError(error) ? statusForCode(code) : 500;
  const message = error instanceof Error ? error.message.replace(/^\[[^\]]+\]\s*/, '') : String(error);

  return {
    type: `https://agentmesh.dev/problems/${code.toLowerCase().replace(/_/g, '-')}`,
    title: code,
    status,
    detail: message,
    code,
  };
}

/**
 * Verifies an incoming request and mints the acknowledgment.
 *
 * The acknowledgment is created here, at accept time, and returned for the
 * caller to attach immediately — **before** the handler runs. That ordering is
 * the point (ADD-TRUST-00 §3.1): a provider that only signs after completing
 * signs only what completed, so its record silently omits every timeout and
 * crash, and a client's report of one stays unfalsifiable.
 */
export async function verifyAddRequest(
  request: AddRequest,
  options: ProviderOptions,
): Promise<AddContext> {
  const now = options.now ?? nowSeconds;
  const verifiedAt = now();
  const maxBytes = options.maxTokenBytes ?? DEFAULT_MAX_TOKEN_BYTES;

  const delegationHeader = header(request, HEADER_DELEGATION);
  const invocationHeader = header(request, HEADER_INVOCATION);

  if (delegationHeader === undefined || invocationHeader === undefined) {
    throw new AddError(
      'ADD_CREDENTIALS_MISSING',
      `both ${HEADER_DELEGATION} and ${HEADER_INVOCATION} headers are required`,
    );
  }

  // Size is bounded before any parsing or cryptography, so an attacker cannot
  // choose how much work a rejected request costs (ADD-DELEG-00 §10.5).
  const chain = decodeToken(delegationHeader, maxBytes);
  const invocation = decodeToken(invocationHeader, maxBytes);

  const verified = await verifyInvocation(invocation, chain, {
    selfDid: options.signer.did,
    trustedRoots: [...options.trustedRoots],
    nonceStore: options.nonceStore,
    args: request.body,
    now: verifiedAt,
    ...(options.ledger === undefined ? {} : { ledger: options.ledger }),
    ...(options.clockSkewSeconds === undefined
      ? {}
      : { clockSkewSeconds: options.clockSkewSeconds }),
    ...(options.consume === undefined ? {} : { consume: options.consume }),
  });

  // An endpoint may serve a narrower slice than the chain permits.
  if (options.ability !== undefined && verified.cmd !== options.ability) {
    throw new AddError(
      'DELEGATION_ABILITY_DENIED',
      `this endpoint serves ${options.ability}, not ${verified.cmd}`,
      { expected: options.ability, got: verified.cmd },
    );
  }
  if (options.resource !== undefined && verified.on !== options.resource) {
    throw new AddError(
      'DELEGATION_RESOURCE_DENIED',
      `this endpoint serves ${options.resource}, not ${verified.on}`,
      { expected: options.resource, got: verified.on },
    );
  }

  const invocationDigest = envelopeDigest(invocation as never);

  const ack = await issueAck(options.signer, {
    inv: invocationDigest,
    aud: verified.holder,
    at: verifiedAt,
    iat: verifiedAt,
  });

  return {
    clientDid: verified.holder,
    rootDid: verified.grant.subject,
    ability: verified.cmd,
    resource: verified.on,
    invocationDigest,
    invocation,
    chain,
    ackToken: encodeToken(ack),
    ack,
    limits: {
      budgets: Object.fromEntries(verified.grant.limits.budgets),
      maxInvocations: verified.grant.limits.maxInvocations,
    },
    verifiedAt,
  };
}

export interface CompletionOptions {
  readonly outcome?: Outcome | undefined;
  /** Response body, digested so the receipt binds to what was returned. */
  readonly body?: string | Uint8Array | undefined;
  readonly settled?: { currency: string; amountMinor: number } | undefined;
  readonly completedAt?: number | undefined;
}

/**
 * Mints this provider's receipt once the handler has finished.
 *
 * Distinct from the acknowledgment on purpose: the acknowledgment says "I
 * accepted this", the receipt says "here is how it went". A provider that
 * emitted only the latter would never record its own failures.
 */
export async function issueProviderReceipt(
  context: AddContext,
  options: ProviderOptions,
  completion: CompletionOptions = {},
): Promise<{ receipt: unknown; token: string }> {
  const now = options.now ?? nowSeconds;
  const completedAt = completion.completedAt ?? now();
  const digest = completion.body === undefined ? undefined : responseDigest(completion.body);

  const receipt = await issueReceipt(options.signer, {
    sub: context.clientDid,
    inv: context.invocationDigest,
    cmd: context.ability,
    on: context.resource,
    outcome: completion.outcome ?? 'success',
    at: completedAt,
    latencyMs: Math.max(0, (completedAt - context.verifiedAt) * 1000),
    ...(digest === undefined ? {} : { response: digest }),
    ...(completion.settled === undefined ? {} : { settled: completion.settled }),
    iat: completedAt,
  });

  return { receipt, token: encodeToken(receipt) };
}
