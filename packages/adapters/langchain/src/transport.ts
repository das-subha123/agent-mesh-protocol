/**
 * Transports: the bridge between a guarded call and the actual request.
 *
 * A tool wrapper cannot reach inside an arbitrary tool's own network code to
 * attach headers, so the credentials have to be handed somewhere explicit.
 * These are the two useful destinations.
 */

import { AddError } from '@agentmesh/core';

import { HEADER_ACK, HEADER_RECEIPT, type AddTransport, type TransportResponse } from './guard.js';

export interface HttpTransportOptions {
  /** Endpoint to call. */
  readonly url: string;
  readonly method?: string;
  readonly headers?: Readonly<Record<string, string>>;
  /** Milliseconds before the request is aborted. Defaults to 30 000. */
  readonly timeoutMs?: number;
  /** Injected for tests. Defaults to the global `fetch`. */
  readonly fetch?: typeof globalThis.fetch;
}

/**
 * Sends the tool input as a JSON body with the ADD headers attached.
 *
 * The response body is captured as text and returned for digesting, so the
 * receipt binds to what was actually received rather than to a re-serialization
 * of a parsed object.
 */
export function httpTransport(options: HttpTransportOptions): AddTransport {
  const doFetch = options.fetch ?? globalThis.fetch;
  if (typeof doFetch !== 'function') {
    throw new AddError('ADAPTER_NO_FETCH', 'no fetch implementation available; pass one explicitly');
  }

  return async ({ input, headers }): Promise<TransportResponse> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 30_000);

    try {
      const response = await doFetch(options.url, {
        method: options.method ?? 'POST',
        headers: {
          'content-type': 'application/json',
          ...options.headers,
          ...headers,
        },
        body: JSON.stringify(input),
        signal: controller.signal,
      });

      const body = await response.text();
      const responseHeaders: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        responseHeaders[key] = value;
      });

      if (!response.ok) {
        // A non-2xx is a failed interaction. Throwing routes it to the failure
        // path in guardedCall, which still mints a receipt.
        throw new AddError('ADAPTER_HTTP_ERROR', `${options.url} responded ${response.status}`, {
          status: response.status,
          body: body.slice(0, 512),
        });
      }

      let output: unknown = body;
      try {
        output = JSON.parse(body) as unknown;
      } catch {
        // A non-JSON body is returned verbatim rather than treated as an error.
      }

      return { output, headers: responseHeaders, body };
    } finally {
      clearTimeout(timer);
    }
  };
}

/** A minimal tool-like object: anything with an `invoke` method. */
export interface ToolLike {
  invoke(input: unknown, config?: unknown): unknown | Promise<unknown>;
  name?: string;
  description?: string;
}

/**
 * Calls an existing tool, offering the ADD headers through LangChain's
 * `configurable` channel.
 *
 * Be precise about what this does and does not achieve. Budget accounting,
 * authority narrowing, and the signed audit trail are enforced *locally* by the
 * guarded call and hold regardless. The headers only reach the wire if the
 * wrapped tool chooses to read them from config and attach them — a tool that
 * ignores them still gets every local protection, and none of the remote ones.
 * For a service that verifies ADD credentials, use {@link httpTransport} or a
 * transport that controls the request directly.
 */
export function toolTransport(tool: ToolLike): AddTransport {
  return async ({ input, headers }): Promise<TransportResponse> => {
    const output = await tool.invoke(input, {
      configurable: { addHeaders: headers },
    });

    return {
      output,
      body: typeof output === 'string' ? output : JSON.stringify(output ?? null),
    };
  };
}
