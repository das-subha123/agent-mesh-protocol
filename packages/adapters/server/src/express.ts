/**
 * Express / connect-style middleware.
 *
 * Imports nothing from Express — the request and response are typed
 * structurally, so this works with Express 4, Express 5, connect, and plain
 * `node:http` without taking a dependency on any of them.
 */

import { AddError, isAddError } from '@agentmesh/core';

import {
  HEADER_ACK,
  HEADER_RECEIPT,
  issueProviderReceipt,
  problemFor,
  verifyAddRequest,
  type AddContext,
  type ProviderOptions,
} from './verify.js';

/** The subset of an Express request this middleware reads. */
export interface RequestLike {
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  [key: string]: unknown;
}

/** The subset of an Express response this middleware writes. */
export interface ResponseLike {
  statusCode: number;
  setHeader(name: string, value: string): unknown;
  getHeader(name: string): unknown;
  headersSent: boolean;
  write(chunk: unknown, ...rest: unknown[]): boolean;
  end(chunk?: unknown, ...rest: unknown[]): unknown;
  [key: string]: unknown;
}

export type NextFunction = (error?: unknown) => void;

export interface AddMiddlewareOptions extends ProviderOptions {
  /**
   * Mint and attach this provider's receipt when the response completes.
   *
   * Enabling this buffers the response body, because the receipt binds to a
   * digest of what was sent and the header must be set before anything is
   * flushed. Fine for JSON APIs; turn it off for streaming endpoints and mint
   * the receipt yourself.
   */
  readonly autoReceipt?: boolean | undefined;
  /** Property on the request that receives the verified context. */
  readonly contextProperty?: string | undefined;
}

/**
 * Verifies ADD credentials, then hands control to the route handler.
 *
 * The acknowledgment is attached before `next()` is called, so it reaches the
 * client even if the handler throws, hangs, or the process dies mid-request.
 * That is the whole reason it exists (ADD-TRUST-00 §3.1) — a provider that only
 * signs completed work leaves its own failures unrecorded and its clients
 * unable to evidence them.
 *
 * Requires a body parser to have run first: the invocation binds a digest of
 * the arguments, and a body this middleware cannot see is a binding it cannot
 * check.
 */
export function createAddMiddleware(options: AddMiddlewareOptions) {
  const contextProperty = options.contextProperty ?? 'addContext';

  return function addMiddleware(
    request: RequestLike,
    response: ResponseLike,
    next: NextFunction,
  ): void {
    void (async () => {
      let context: AddContext;

      try {
        context = await verifyAddRequest(
          { headers: request.headers, body: request.body },
          options,
        );
      } catch (error) {
        sendProblem(response, error);
        return;
      }

      // Attached before the handler runs, on purpose.
      response.setHeader(HEADER_ACK, context.ackToken);
      request[contextProperty] = context;

      if (options.autoReceipt === true) {
        attachReceiptOnCompletion(response, context, options);
      }

      next();
    })();
  };
}

/** Writes an RFC 7807 problem document. */
function sendProblem(response: ResponseLike, error: unknown): void {
  const problem = problemFor(error);
  if (response.headersSent) return;

  response.statusCode = problem.status;
  response.setHeader('content-type', 'application/problem+json');
  response.end(JSON.stringify(problem));
}

/**
 * Buffers the response so a receipt can be minted over its digest.
 *
 * Signing is asynchronous and the header must precede the body, so the
 * response is held until the receipt exists. The alternative — HTTP trailers —
 * is too poorly supported by clients to rely on.
 */
function attachReceiptOnCompletion(
  response: ResponseLike,
  context: AddContext,
  options: AddMiddlewareOptions,
): void {
  const chunks: Buffer[] = [];
  const originalWrite = response.write.bind(response);
  const originalEnd = response.end.bind(response);

  response.write = (chunk: unknown, ...rest: unknown[]): boolean => {
    if (chunk !== undefined && chunk !== null) chunks.push(toBuffer(chunk));
    return originalWrite(chunk, ...rest);
  };

  response.end = (chunk?: unknown, ...rest: unknown[]): unknown => {
    if (typeof chunk === 'function') {
      // `end(callback)` — no body.
      return finish(undefined, [chunk, ...rest]);
    }
    if (chunk !== undefined && chunk !== null) chunks.push(toBuffer(chunk));
    return finish(chunk, rest);
  };

  function finish(chunk: unknown, rest: unknown[]): unknown {
    // Restore first, so the eventual real end() is not re-intercepted.
    response.write = originalWrite as ResponseLike['write'];
    response.end = originalEnd as ResponseLike['end'];

    const body = Buffer.concat(chunks);
    const outcome = response.statusCode >= 500 ? 'failure' : response.statusCode >= 400 ? 'refused' : 'success';

    void issueProviderReceipt(context, options, { outcome, body: new Uint8Array(body) })
      .then(({ token }) => {
        if (!response.headersSent) response.setHeader(HEADER_RECEIPT, token);
      })
      .catch(() => {
        // A receipt that cannot be minted must not take the response down with
        // it; the client still gets its answer, minus the corroboration.
      })
      .finally(() => {
        originalEnd(chunk, ...rest);
      });

    return response;
  }
}

function toBuffer(chunk: unknown): Buffer {
  if (Buffer.isBuffer(chunk)) return chunk;
  if (typeof chunk === 'string') return Buffer.from(chunk, 'utf8');
  if (chunk instanceof Uint8Array) return Buffer.from(chunk);
  return Buffer.from(String(chunk), 'utf8');
}

/** Reads the verified context an earlier middleware attached. */
export function addContext(request: RequestLike, property = 'addContext'): AddContext {
  const context = request[property];
  if (context === undefined) {
    throw new AddError(
      'ADD_CONTEXT_MISSING',
      `no ADD context on the request; is createAddMiddleware() mounted before this handler?`,
    );
  }
  return context as AddContext;
}

export { isAddError };
