/**
 * LangChain binding.
 *
 * Deliberately imports nothing from LangChain. The wrapper clones the tool
 * while preserving its prototype, so the result stays an instance of whatever
 * class it started as — `instanceof StructuredTool` still holds, agent
 * executors still accept it — without this package taking a dependency that
 * would need chasing across LangChain releases. It works with `@langchain/core`
 * tools, LangGraph tools, and anything else shaped like them.
 */

import { AddError } from '@agentmesh/core';

import { guardedCall, type GuardOptions, type GuardedCallResult } from './guard.js';
import { toolTransport, type ToolLike } from './transport.js';

/** Options for {@link wrapAddTool}: everything `guardedCall` needs but the transport. */
export interface WrapAddToolOptions extends Omit<GuardOptions, 'transport'> {
  /**
   * How the call reaches the service. Defaults to invoking the wrapped tool,
   * offering the ADD headers through LangChain's `configurable` channel.
   */
  readonly transport?: GuardOptions['transport'] | undefined;
  /** Called after every attempt, successful or not. */
  readonly onResult?: ((result: GuardedCallResult) => void) | undefined;
}

/**
 * Wraps a LangChain tool so every call is delegated, bound, and receipted.
 *
 * ```ts
 * const guarded = wrapAddTool(invoiceTool, {
 *   signer,
 *   chain,                                   // authority this agent already holds
 *   provider: acmeDid,
 *   ability: 'invoice/read',
 *   resource: (input) => `https://api.acme.example/invoices/${input.id}`,
 *   budget: { currency: 'USD', amountMinor: 5 },   // $0.05 — minor units, never a float
 *   ttlSeconds: 60,
 * });
 * ```
 *
 * What this enforces locally, regardless of the service: authority is narrowed
 * to one ability on one resource, the credential is scoped to a fresh key that
 * expires with the call, and every attempt produces a signed receipt. What it
 * cannot enforce alone: whether the *service* honours any of it. That requires
 * the provider to verify — see `agent-mesh dev` for a local one that does.
 */
export function wrapAddTool<T extends ToolLike>(tool: T, options: WrapAddToolOptions): T {
  if (typeof tool?.invoke !== 'function') {
    throw new AddError(
      'ADAPTER_NOT_A_TOOL',
      'wrapAddTool expects an object with an invoke() method, such as a LangChain tool',
    );
  }

  const transport = options.transport ?? toolTransport(tool);

  // Preserve the prototype so the wrapper is still an instance of the original
  // class. Returning a plain object would break `instanceof` checks that agent
  // executors and tool-binding code perform.
  const guarded = Object.create(Object.getPrototypeOf(tool) as object) as T & {
    invoke: (input: unknown, config?: unknown) => Promise<unknown>;
  };
  Object.assign(guarded, tool);

  guarded.invoke = async (input: unknown): Promise<unknown> => {
    const result = await guardedCall(input, { ...options, transport });
    options.onResult?.(result);
    return result.output;
  };

  return guarded as T;
}

/**
 * Wraps several tools with shared options.
 *
 * `ability` and `resource` are usually per-tool, so each entry supplies its own.
 */
export function wrapAddTools<T extends ToolLike>(
  entries: readonly {
    readonly tool: T;
    readonly ability: string;
    readonly resource: GuardOptions['resource'];
    readonly budget?: GuardOptions['budget'];
  }[],
  shared: Omit<WrapAddToolOptions, 'ability' | 'resource' | 'budget'>,
): T[] {
  return entries.map((entry) =>
    wrapAddTool(entry.tool, {
      ...shared,
      ability: entry.ability,
      resource: entry.resource,
      ...(entry.budget === undefined ? {} : { budget: entry.budget }),
    }),
  );
}
