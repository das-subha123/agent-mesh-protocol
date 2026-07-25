/**
 * `@agentmesh/langchain` — ADD Protocol client-side adapter.
 *
 * Gives an existing LangChain tool bounded authority, a spend cap in integer
 * minor units, and a signed audit trail, without rewriting the agent loop.
 *
 * Scope, stated plainly: this is the *client* half. It narrows what a call may
 * do, scopes the credential to a fresh key that expires with the call, and
 * records a receipt for every attempt including the failures. It cannot make an
 * indifferent service honour any of that — for the enforcing half, the service
 * must verify, which `agent-mesh dev` does locally.
 */

export {
  budgetFromMajor,
  guardedCall,
  HEADER_ACK,
  HEADER_DELEGATION,
  HEADER_INVOCATION,
  HEADER_RECEIPT,
  type AddTransport,
  type Budget,
  type GuardOptions,
  type GuardedCallResult,
  type TransportRequest,
  type TransportResponse,
} from './guard.js';

export { httpTransport, toolTransport, type HttpTransportOptions, type ToolLike } from './transport.js';

export { wrapAddTool, wrapAddTools, type WrapAddToolOptions } from './langchain.js';

/** Error codes raised by this adapter. */
export type AdapterErrorCode =
  | 'ADAPTER_BUDGET_INVALID'
  | 'ADAPTER_NOT_A_TOOL'
  | 'ADAPTER_NO_FETCH'
  | 'ADAPTER_HTTP_ERROR';
