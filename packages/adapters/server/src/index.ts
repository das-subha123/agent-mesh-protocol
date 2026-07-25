/**
 * `@agentmesh/server` — ADD Protocol provider-side middleware.
 *
 * The enforcing half. The client adapter narrows what a call may do and records
 * what happened; none of that binds a service until the service checks. This is
 * the check.
 *
 * A request reaches the handler only if its delegation chain descends from a
 * trusted root, its invocation is signed by the chain's holder, its argument
 * digest matches the body actually received, and its nonce has not been seen.
 * Everything else gets an RFC 7807 problem document and a status that says
 * whether fresh credentials would help.
 *
 * Specification: `spec/add-deleg-00.md` §7–§8, `spec/add-trust-00.md` §3, §7.3.
 */

export {
  DEFAULT_MAX_TOKEN_BYTES,
  HEADER_ACK,
  HEADER_DELEGATION,
  HEADER_INVOCATION,
  HEADER_RECEIPT,
  issueProviderReceipt,
  problemFor,
  statusForCode,
  verifyAddRequest,
  type AddContext,
  type AddRequest,
  type CompletionOptions,
  type ProblemDetail,
  type ProviderOptions,
} from './verify.js';

export {
  addContext,
  createAddMiddleware,
  type AddMiddlewareOptions,
  type NextFunction,
  type RequestLike,
  type ResponseLike,
} from './express.js';

export {
  withAddVerification,
  type FetchHandlerOptions,
  type VerifiedFetchHandler,
} from './fetch.js';

/** Error codes raised by this middleware, in addition to the protocol's own. */
export type ServerErrorCode = 'ADD_CREDENTIALS_MISSING' | 'ADD_CONTEXT_MISSING' | 'ADD_INTERNAL';
