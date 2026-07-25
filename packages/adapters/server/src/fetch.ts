/**
 * Fetch-handler wrapper.
 *
 * Works anywhere the platform speaks `Request`/`Response` — Deno, Bun,
 * Cloudflare Workers, Next.js route handlers, Hono. Cleaner than the Express
 * binding because a `Response` is a value, so the receipt header can be added
 * without buffering tricks.
 */

import { nowSeconds } from '@agentmesh/core';

import {
  HEADER_ACK,
  HEADER_RECEIPT,
  issueProviderReceipt,
  problemFor,
  verifyAddRequest,
  type AddContext,
  type ProviderOptions,
} from './verify.js';

export interface FetchHandlerOptions extends ProviderOptions {
  readonly autoReceipt?: boolean | undefined;
}

/** A handler that receives the verified context alongside the request. */
export type VerifiedFetchHandler = (
  request: Request,
  context: AddContext,
) => Response | Promise<Response>;

/**
 * Wraps a fetch handler with ADD verification.
 *
 * ```ts
 * export default { fetch: withAddVerification(handler, { signer, trustedRoots, nonceStore }) };
 * ```
 *
 * The acknowledgment is attached to every response this wrapper produces,
 * including the one produced when the handler throws — a provider's own
 * failures must leave the same evidence its successes do.
 */
export function withAddVerification(
  handler: VerifiedFetchHandler,
  options: FetchHandlerOptions,
): (request: Request) => Promise<Response> {
  return async (request: Request): Promise<Response> => {
    const headers: Record<string, string> = {};
    request.headers.forEach((value, key) => {
      headers[key] = value;
    });

    // The body is read once and reused, so the handler still sees it after the
    // argument digest has been checked against it.
    const raw = await request.clone().text();
    let body: unknown;
    try {
      body = raw.length === 0 ? undefined : (JSON.parse(raw) as unknown);
    } catch {
      body = raw;
    }

    let context: AddContext;
    try {
      context = await verifyAddRequest({ headers, body }, options);
    } catch (error) {
      const problem = problemFor(error);
      return new Response(JSON.stringify(problem), {
        status: problem.status,
        headers: { 'content-type': 'application/problem+json' },
      });
    }

    let response: Response;
    let outcome: 'success' | 'failure' = 'success';

    try {
      response = await handler(request, context);
    } catch (error) {
      outcome = 'failure';
      const problem = problemFor(error);
      response = new Response(JSON.stringify(problem), {
        status: problem.status === 400 ? 500 : problem.status,
        headers: { 'content-type': 'application/problem+json' },
      });
    }

    const responseBody = await response.clone().text();
    const outHeaders = new Headers(response.headers);
    outHeaders.set(HEADER_ACK, context.ackToken);

    if (options.autoReceipt === true) {
      try {
        const { token } = await issueProviderReceipt(context, options, {
          outcome: outcome === 'failure' || response.status >= 500 ? 'failure' : response.status >= 400 ? 'refused' : 'success',
          body: responseBody,
          completedAt: (options.now ?? nowSeconds)(),
        });
        outHeaders.set(HEADER_RECEIPT, token);
      } catch {
        // A receipt that cannot be minted must not take the response with it.
      }
    }

    return new Response(responseBody, {
      status: response.status,
      statusText: response.statusText,
      headers: outHeaders,
    });
  };
}
