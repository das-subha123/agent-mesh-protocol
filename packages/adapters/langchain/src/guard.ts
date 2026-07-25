/**
 * The guarded call — framework-agnostic.
 *
 * One function turns "call this service" into the full ADD client loop:
 * attenuate authority down to this single call, bind the request to a key,
 * carry the credentials on the wire, and record what happened. Nothing here
 * imports a framework, so the same core backs the LangChain binding and any
 * other that follows.
 */

import {
  AddError,
  createSigner,
  envelopeDigest,
  generateKeyPair,
  nowSeconds,
  type Signer,
} from '@agentmesh/core';
import {
  attenuateDelegation,
  budget as budgetCaveat,
  decodeToken,
  encodeToken,
  issueInvocation,
  maxInvocations,
  verifyChain,
  type Caveat,
  type ConsumptionLedger,
  type DelegationChain,
} from '@agentmesh/delegation';
import {
  issueReceipt,
  responseDigest,
  verifyAck,
  type AttestationLedger,
  type Outcome,
} from '@agentmesh/trust';

/** Header carrying the delegation chain (ADD-DELEG-00 §6.3). */
export const HEADER_DELEGATION = 'X-Agent-Delegation';
/** Header carrying the invocation (ADD-DELEG-00 §6.3). */
export const HEADER_INVOCATION = 'X-Agent-Invocation';
/** Header carrying the provider's acknowledgment (ADD-TRUST-00 §7.3). */
export const HEADER_ACK = 'X-Agent-Ack';
/** Header carrying a receipt (ADD-TRUST-00 §7.3). */
export const HEADER_RECEIPT = 'X-Agent-Receipt';

/**
 * A per-call budget.
 *
 * Integer minor units of an ISO 4217 currency — `$0.05` is
 * `{ currency: 'USD', amountMinor: 5 }`. Floating point is refused at this
 * boundary rather than deeper in, because binary floating point cannot
 * represent decimal currency exactly and a signed authorization is the last
 * place a rounding discrepancy belongs.
 */
export interface Budget {
  readonly currency: string;
  readonly amountMinor: number;
}

export interface TransportRequest {
  /** The tool input, unchanged. */
  readonly input: unknown;
  /** ADD credentials to place on the outgoing request. */
  readonly headers: Readonly<Record<string, string>>;
  readonly ability: string;
  readonly resource: string;
  /** DID the invocation is addressed to. */
  readonly provider: string;
}

export interface TransportResponse {
  /** Whatever the service returned; passed through to the caller. */
  readonly output: unknown;
  /** Response headers, read for `X-Agent-Ack` and `X-Agent-Receipt`. */
  readonly headers?: Readonly<Record<string, string>> | undefined;
  /** Raw response bytes or text, digested into the receipt when supplied. */
  readonly body?: string | Uint8Array | undefined;
  /** Amount actually charged, if the service reports one. */
  readonly settled?: Budget | undefined;
}

/**
 * Performs the actual call.
 *
 * Supplied by the caller, because a wrapper cannot reach inside an arbitrary
 * tool's own network code to attach headers. Making the transport explicit is
 * the difference between an adapter that works and one that silently drops
 * its credentials.
 */
export type AddTransport = (request: TransportRequest) => Promise<TransportResponse>;

export interface GuardOptions {
  /** Identity of the calling agent. */
  readonly signer: Signer;
  /** Delegation chain granting this agent its authority, root first. */
  readonly chain: DelegationChain;
  /** DID of the service being invoked. */
  readonly provider: string;
  /** Ability this tool exercises. */
  readonly ability: string;
  /** Concrete resource, or a function deriving one from the tool input. */
  readonly resource: string | ((input: unknown) => string);
  /** Per-call spend ceiling. */
  readonly budget?: Budget | undefined;
  /** Per-call invocation ceiling. Defaults to 1. */
  readonly maxCalls?: number | undefined;
  readonly ttlSeconds?: number | undefined;
  /**
   * Mint a throwaway key per call and attenuate to it instead of to this agent.
   *
   * Default `false`, and the default is the one most deployments want. Scoping
   * the credential does not require a new key — the agent attenuates to itself,
   * which narrows the chain to one ability, one resource, and one budget just
   * as effectively.
   *
   * Turning this on buys unlinkability: the credential that crosses the
   * transport boundary names a key nobody can tie to this agent. It costs the
   * audit trail, because ADD-TRUST-00 §6.1 requires a receipt's issuer to be a
   * party to the invocation, so receipts are then signed by the throwaway key
   * and accumulate under an identity that vanishes after the call.
   */
  readonly ephemeral?: boolean | undefined;
  readonly transport: AddTransport;
  /** Records this agent's own receipts. */
  readonly ledger?: AttestationLedger | undefined;
  /**
   * Enforce the parent chain's cumulative caveats locally, before calling.
   *
   * Without this, the adapter mints correct credentials and trusts the
   * provider to honour them. With it, the client refuses to exceed its own
   * budget even against a provider that never checks — which is the only
   * protection available when the service is the thing you don't trust.
   */
  readonly enforce?:
    | {
        readonly trustedRoots: readonly string[];
        readonly consumption: ConsumptionLedger;
      }
    | undefined;
  /** Injected for deterministic tests. */
  readonly now?: (() => number) | undefined;
}

export interface GuardedCallResult {
  readonly output: unknown;
  readonly outcome: Outcome;
  readonly invocationDigest: string;
  /**
   * The invocation envelope that was sent.
   *
   * Returned because grading any receipt for this interaction requires it
   * (ADD-TRUST-00 §6.1) — without it a caller holding both parties' receipts
   * still could not establish that they describe the same real interaction.
   */
  readonly invocation: unknown;
  /** The delegation chain that was sent, after narrowing. */
  readonly chain: unknown;
  /** This agent's own receipt, always minted. */
  readonly receipt: unknown;
  /** The provider's acknowledgment, when it returned one. */
  readonly ack: unknown | undefined;
  /** A receipt the provider returned, unverified and unrecorded here. */
  readonly providerReceipt: unknown | undefined;
  readonly latencyMs: number;
}

function assertBudget(budget: Budget | undefined): void {
  if (budget === undefined) return;
  if (!/^[A-Z]{3}$/.test(budget.currency)) {
    throw new AddError(
      'ADAPTER_BUDGET_INVALID',
      `budget currency must be an ISO 4217 code matching [A-Z]{3}; got ${JSON.stringify(budget.currency)}. ` +
        'Scale suffixes such as "USD_MICROS" are not currencies — amountMinor is already in the currency\'s minor unit.',
      { currency: budget.currency },
    );
  }
  if (!Number.isSafeInteger(budget.amountMinor) || budget.amountMinor < 0) {
    throw new AddError(
      'ADAPTER_BUDGET_INVALID',
      `budget amountMinor must be a non-negative integer in minor units ($0.05 is 5, not 0.05); got ${budget.amountMinor}`,
      { amountMinor: budget.amountMinor },
    );
  }
}

/** Converts a major-unit amount to minor units, refusing values that cannot be exact. */
export function budgetFromMajor(currency: string, amount: number, minorPerMajor = 100): Budget {
  const scaled = amount * minorPerMajor;
  const rounded = Math.round(scaled);
  if (Math.abs(scaled - rounded) > 1e-9) {
    throw new AddError(
      'ADAPTER_BUDGET_INVALID',
      `${amount} ${currency} is not representable in minor units at 1/${minorPerMajor}`,
      { amount, minorPerMajor },
    );
  }
  // Conversion happens here, at the boundary, so no float ever reaches an
  // envelope.
  return { currency, amountMinor: rounded };
}

function headerValue(
  headers: Readonly<Record<string, string>> | undefined,
  name: string,
): string | undefined {
  if (headers === undefined) return undefined;
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === wanted) return value;
  }
  return undefined;
}

/**
 * Runs one guarded call.
 *
 * A receipt is minted whether the call succeeds or fails: an agent that only
 * records its successes builds a record that overstates its counterparties
 * (ADD-TRUST-00 §3.1), and a failure the client can evidence is worth more
 * than one it can only assert.
 */
export async function guardedCall(
  input: unknown,
  options: GuardOptions,
): Promise<GuardedCallResult> {
  assertBudget(options.budget);

  const clock = options.now ?? nowSeconds;
  const startedAt = clock();
  const ttlSeconds = options.ttlSeconds ?? 60;
  const resource =
    typeof options.resource === 'function' ? options.resource(input) : options.resource;

  // Narrow the authority to exactly this call, so the credential crossing the
  // transport boundary carries one ability on one resource under one budget
  // rather than everything this agent may do.
  const useEphemeral = options.ephemeral === true;
  const caveats: Caveat[] = [];
  if (options.budget !== undefined) {
    caveats.push(budgetCaveat(options.budget.currency, options.budget.amountMinor));
  }
  caveats.push(maxInvocations(options.maxCalls ?? 1));

  // Local enforcement, before anything leaves the process. Consuming the
  // budget here means a provider that ignores the caveat still cannot cause
  // this agent to overspend.
  if (options.enforce !== undefined) {
    const grant = await verifyChain(options.chain, {
      trustedRoots: [...options.enforce.trustedRoots],
      ability: options.ability,
      resource,
      ledger: options.enforce.consumption,
      now: startedAt,
    });
    await options.enforce.consumption.consume(
      grant.chainId,
      {
        invocations: 1,
        ...(options.budget === undefined
          ? {}
          : {
              spend: {
                currency: options.budget.currency,
                amountMinor: options.budget.amountMinor,
              },
            }),
      },
      grant.limits,
    );
  }

  let callChain: DelegationChain = options.chain;
  let callSigner: Signer = options.signer;

  // Attenuating to self keeps this agent the holder, so it signs the
  // invocation and its receipts bind to it. With `ephemeral`, the throwaway key
  // becomes the holder and must therefore sign both.
  const holder = useEphemeral ? createSigner(generateKeyPair()) : options.signer;
  callSigner = holder;
  callChain = await attenuateDelegation(options.signer, options.chain, {
    aud: holder.did,
    can: [options.ability],
    on: resource,
    caveats,
    iat: startedAt,
    ttlSeconds,
  });

  const invocation = await issueInvocation(callSigner, {
    aud: options.provider,
    cmd: options.ability,
    on: resource,
    prf: envelopeDigest(callChain[callChain.length - 1] as never),
    args: input,
    iat: startedAt,
    ttlSeconds,
  });

  const headers: Record<string, string> = {
    [HEADER_DELEGATION]: encodeToken(callChain),
    [HEADER_INVOCATION]: encodeToken(invocation),
  };

  const invocationDigest = envelopeDigest(invocation as never);

  let response: TransportResponse | undefined;
  let outcome: Outcome = 'success';
  let failure: unknown;

  try {
    response = await options.transport({
      input,
      headers,
      ability: options.ability,
      resource,
      provider: options.provider,
    });
  } catch (error) {
    // A thrown transport is a failed interaction, not a reason to skip the
    // record. Distinguish a timeout so the receipt says what happened.
    outcome = isTimeout(error) ? 'timeout' : 'failure';
    failure = error;
  }

  const finishedAt = clock();
  const latencyMs = Math.max(0, (finishedAt - startedAt) * 1000);

  // The provider's acknowledgment is what turns a failure report from an
  // assertion into evidence, so it is collected even on the failure path.
  const ackToken = headerValue(response?.headers, HEADER_ACK);
  let ack: unknown;
  if (ackToken !== undefined) {
    try {
      const decoded = decodeToken(ackToken, 65536);
      const verified = await verifyAck(decoded, { now: finishedAt });
      // An acknowledgment for a different invocation is not ours to keep.
      ack = verified.payload.inv === invocationDigest ? decoded : undefined;
    } catch {
      // A malformed acknowledgment costs us corroboration, not the call.
      ack = undefined;
    }
  }

  const providerReceiptToken = headerValue(response?.headers, HEADER_RECEIPT);
  let providerReceipt: unknown;
  if (providerReceiptToken !== undefined) {
    try {
      providerReceipt = decodeToken(providerReceiptToken, 65536);
    } catch {
      providerReceipt = undefined;
    }
  }

  const digest = response?.body === undefined ? undefined : responseDigest(response.body);

  // Signed by the invocation's signer, because a receipt whose issuer was not
  // a party to the interaction is refused (ADD-TRUST-00 §6.1).
  const receipt = await issueReceipt(callSigner, {
    sub: options.provider,
    inv: invocationDigest,
    ...(ack === undefined ? {} : { ack: envelopeDigest(ack as never) }),
    cmd: options.ability,
    on: resource,
    outcome,
    at: finishedAt,
    latencyMs,
    ...(digest === undefined ? {} : { response: digest }),
    ...(response?.settled === undefined ? {} : { settled: response.settled }),
    chain: envelopeDigest(options.chain[0] as never),
    iat: finishedAt,
  });

  if (options.ledger !== undefined) {
    try {
      await options.ledger.record(receipt, {
        invocation,
        ...(ack === undefined ? {} : { ack }),
        now: finishedAt,
      });
    } catch (recordError) {
      // Bookkeeping must never obscure why the call actually failed; the
      // transport error is the one the caller needs.
      if (failure === undefined) throw recordError;
    }
  }

  if (failure !== undefined) throw failure;

  return {
    output: response?.output,
    outcome,
    invocationDigest,
    invocation,
    chain: callChain,
    receipt,
    ack,
    providerReceipt,
    latencyMs,
  };
}

function isTimeout(error: unknown): boolean {
  const name = (error as { name?: string } | null)?.name ?? '';
  const message = (error as { message?: string } | null)?.message ?? '';
  return name === 'TimeoutError' || name === 'AbortError' || /timed?\s*out/i.test(message);
}
