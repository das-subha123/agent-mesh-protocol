/**
 * Consumption accounting for stateful caveats (ADD-DELEG-00 §5.4).
 *
 * `add/budget` and `add/max-invocations` bound *cumulative* consumption, which
 * no amount of signature checking can establish. A verifier honoring them must
 * consult a ledger keyed by the chain's root delegation digest.
 */

import { AddError } from '@agentmesh/core';

import type { ConsumptionLimits } from './caveats.js';

export interface ConsumptionTotals {
  readonly invocations: number;
  /** Spend so far, keyed by ISO 4217 currency, in minor units. */
  readonly spentMinor: ReadonlyMap<string, number>;
}

export interface ConsumptionRequest {
  /** Invocations to record. Normally 1. */
  readonly invocations: number;
  /** Spend to record, if this invocation costs money. */
  readonly spend?: { readonly currency: string; readonly amountMinor: number } | undefined;
}

/**
 * Records and bounds cumulative consumption for a delegation chain.
 *
 * Implementations **must** make {@link consume} atomic with respect to
 * concurrent invocations. A check-then-debit that is not atomic lets
 * simultaneous requests jointly exceed the limit — which is the entire failure
 * mode a budget exists to prevent.
 */
export interface ConsumptionLedger {
  /** Current totals for a chain. Used for read-only chain inspection. */
  totals(chainId: string): Promise<ConsumptionTotals>;
  /**
   * Atomically records `request` against `chainId`, or throws
   * `DELEGATION_CAVEAT_FAILED` if doing so would exceed `limits`.
   */
  consume(
    chainId: string,
    request: ConsumptionRequest,
    limits: ConsumptionLimits,
  ): Promise<ConsumptionTotals>;
}

interface MutableTotals {
  invocations: number;
  spentMinor: Map<string, number>;
}

const EMPTY_TOTALS: ConsumptionTotals = { invocations: 0, spentMinor: new Map() };

/**
 * Reference {@link ConsumptionLedger} backed by a `Map`.
 *
 * Suitable for a single process. Its atomicity comes from JavaScript's
 * run-to-completion semantics: {@link consume} performs its check and its debit
 * without an intervening `await`, so no other task can interleave. A
 * multi-process deployment needs a ledger with real transactions — this class
 * would silently permit each process its own full budget.
 */
export class InMemoryConsumptionLedger implements ConsumptionLedger {
  readonly #state = new Map<string, MutableTotals>();

  async totals(chainId: string): Promise<ConsumptionTotals> {
    const entry = this.#state.get(chainId);
    if (entry === undefined) return EMPTY_TOTALS;
    return { invocations: entry.invocations, spentMinor: new Map(entry.spentMinor) };
  }

  async consume(
    chainId: string,
    request: ConsumptionRequest,
    limits: ConsumptionLimits,
  ): Promise<ConsumptionTotals> {
    // Deliberately synchronous from here to the write: no `await` may separate
    // the check from the debit.
    const entry = this.#state.get(chainId) ?? { invocations: 0, spentMinor: new Map() };

    const nextInvocations = entry.invocations + request.invocations;
    if (limits.maxInvocations !== undefined && nextInvocations > limits.maxInvocations) {
      throw new AddError(
        'DELEGATION_CAVEAT_FAILED',
        `invocation limit exceeded: ${nextInvocations} > ${limits.maxInvocations}`,
        { chainId, limit: limits.maxInvocations, attempted: nextInvocations },
      );
    }

    const nextSpend = new Map(entry.spentMinor);
    if (request.spend !== undefined) {
      const { currency, amountMinor } = request.spend;
      const limit = limits.budgets.get(currency);
      if (limit === undefined) {
        throw new AddError(
          'DELEGATION_CAVEAT_FAILED',
          `chain authorizes no ${currency} spend`,
          { chainId, currency },
        );
      }
      const total = (nextSpend.get(currency) ?? 0) + amountMinor;
      if (total > limit) {
        throw new AddError(
          'DELEGATION_CAVEAT_FAILED',
          `budget exceeded for ${currency}: ${total} > ${limit} (minor units)`,
          { chainId, currency, limitMinor: limit, attemptedMinor: total },
        );
      }
      nextSpend.set(currency, total);
    }

    this.#state.set(chainId, { invocations: nextInvocations, spentMinor: nextSpend });
    return { invocations: nextInvocations, spentMinor: new Map(nextSpend) };
  }

  /** Test and operational helper: forget all accounting. */
  reset(): void {
    this.#state.clear();
  }
}

/**
 * Tracks invocation nonces to enforce at-most-once semantics
 * (ADD-DELEG-00 §8.2 step 7).
 */
export interface NonceStore {
  /**
   * Records `nonce` for `holder` and returns `false` if it was already present.
   * Must be atomic.
   *
   * `nowSeconds` is supplied by the verifier rather than read from the system
   * clock. A store consulting its own clock could evict entries the verifier
   * still considers live, and an early eviction silently re-permits a replay -
   * the one thing this store exists to prevent.
   */
  claim(
    holder: string,
    nonce: string,
    expiresAtSeconds: number,
    nowSeconds: number,
  ): Promise<boolean>;
}

/**
 * Reference {@link NonceStore} backed by a `Map`, evicting on expiry.
 *
 * Single-process only, for the same reason as
 * {@link InMemoryConsumptionLedger}: two processes would each accept the same
 * invocation once.
 */
export class InMemoryNonceStore implements NonceStore {
  readonly #seen = new Map<string, number>();

  async claim(
    holder: string,
    nonce: string,
    expiresAtSeconds: number,
    nowSeconds: number,
  ): Promise<boolean> {
    const key = `${holder} ${nonce}`;

    // Opportunistic eviction keeps the cache bounded by the accepted `exp`
    // horizon rather than by total traffic.
    for (const [seenKey, expiry] of this.#seen) {
      if (expiry <= nowSeconds) this.#seen.delete(seenKey);
    }

    if (this.#seen.has(key)) return false;
    this.#seen.set(key, expiresAtSeconds);
    return true;
  }

  reset(): void {
    this.#seen.clear();
  }
}
