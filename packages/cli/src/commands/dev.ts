/**
 * `agent-mesh dev` — a local mesh daemon.
 *
 * Runs an in-memory registry, verifier, and attestation ledger over plain
 * `node:http`, so a developer can exercise all four ADD layers without
 * deploying anything. Every request is echoed to the terminal as a live event
 * log, which is the fastest way to see why a delegation was rejected.
 *
 * This is a development tool. It binds to loopback, trusts whatever roots the
 * caller names, and keeps everything in memory. It is not a production
 * registry and deliberately does not try to be one.
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';

import { AddError, isAddError } from '@agentmesh/core';
import {
  InMemoryConsumptionLedger,
  InMemoryNonceStore,
  verifyChain,
  verifyChainToken,
  verifyInvocation,
} from '@agentmesh/delegation';
import { InMemoryManifestRegistry } from '@agentmesh/manifest';
import {
  InMemoryAttestationLedger,
  scoreSubject,
  weightTrustedIssuers,
} from '@agentmesh/trust';

import { shortDid, style } from '../output.js';

export interface DevOptions {
  readonly port?: number;
  readonly host?: string;
  /** Suppresses the event log, for tests. */
  readonly quiet?: boolean;
}

export interface MeshEvent {
  readonly at: number;
  readonly method: string;
  readonly path: string;
  readonly status: number;
  readonly detail: string;
}

export interface DevServer {
  readonly server: Server;
  readonly port: number;
  readonly url: string;
  readonly events: readonly MeshEvent[];
  close(): Promise<void>;
}

const MAX_BODY_BYTES = 1_048_576;

/** Reads a JSON request body, bounded before parsing. */
async function readJson(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;

  for await (const chunk of request) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) {
      throw new AddError('CLI_BODY_TOO_LARGE', `request body exceeds ${MAX_BODY_BYTES} bytes`);
    }
    chunks.push(chunk as Buffer);
  }

  if (chunks.length === 0) return undefined;
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  } catch (cause) {
    throw new AddError('CLI_INPUT_MALFORMED', 'request body is not valid JSON', {
      cause: cause instanceof Error ? cause.message : String(cause),
    });
  }
}

function requireObject(body: unknown, field: string): Record<string, unknown> {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new AddError('CLI_INPUT_MALFORMED', `expected a JSON object with "${field}"`);
  }
  return body as Record<string, unknown>;
}

function requireStringArray(value: unknown, field: string): string[] {
  if (!Array.isArray(value) || !value.every((entry) => typeof entry === 'string')) {
    throw new AddError('CLI_INPUT_MALFORMED', `"${field}" must be an array of strings`);
  }
  return value as string[];
}

/**
 * Starts the daemon.
 *
 * Returns once the port is bound, so tests can drive it without racing.
 */
export async function startDevServer(options: DevOptions = {}): Promise<DevServer> {
  const registry = new InMemoryManifestRegistry();
  const attestations = new InMemoryAttestationLedger();
  const consumption = new InMemoryConsumptionLedger();
  const nonces = new InMemoryNonceStore();
  const events: MeshEvent[] = [];

  const log = (event: MeshEvent): void => {
    events.push(event);
    if (options.quiet === true) return;

    const colour = event.status < 300 ? style.green : event.status < 500 ? style.yellow : style.red;
    const stamp = new Date(event.at * 1000).toISOString().slice(11, 19);
    process.stdout.write(
      `  ${style.grey(stamp)} ${colour(String(event.status).padEnd(3))} ${style.bold(
        event.method.padEnd(4),
      )} ${event.path.padEnd(28)} ${style.grey(event.detail)}\n`,
    );
  };

  const routes: Record<string, (body: unknown, url: URL) => Promise<{ status: number; body: unknown; detail: string }>> = {
    'POST /registry/manifests': async (body) => {
      const input = requireObject(body, 'manifest');
      const manifest = await registry.publish(input['manifest'], {
        ...(input['origin'] === undefined ? {} : { origin: input['origin'] as never }),
      });
      return {
        status: 201,
        body: { subject: manifest.subject, verifiedDomains: manifest.verifiedDomains },
        detail: `published ${shortDid(manifest.subject)} (${manifest.capabilities.length} capabilities)`,
      };
    },

    'GET /registry/find': async (_body, url) => {
      const ability = url.searchParams.get('ability');
      if (ability === null) {
        throw new AddError('CLI_INPUT_MALFORMED', 'query parameter "ability" is required');
      }
      const resource = url.searchParams.get('resource');
      const found = await registry.find({
        ability,
        ...(resource === null ? {} : { resource }),
      });
      return {
        status: 200,
        body: {
          matches: found.map((manifest) => ({
            subject: manifest.subject,
            name: manifest.payload.name,
            capabilities: manifest.capabilities,
            verifiedDomains: manifest.verifiedDomains,
          })),
        },
        detail: `${found.length} match(es) for ${ability}`,
      };
    },

    'POST /verify/chain': async (body) => {
      const input = requireObject(body, 'chain');
      const trustedRoots = requireStringArray(input['trustedRoots'], 'trustedRoots');
      const grant =
        typeof input['token'] === 'string'
          ? await verifyChainToken(input['token'], { trustedRoots, ledger: consumption })
          : await verifyChain(input['chain'], { trustedRoots, ledger: consumption });

      return {
        status: 200,
        body: {
          subject: grant.subject,
          holder: grant.holder,
          can: grant.can,
          on: grant.on,
          exp: grant.exp,
          caveats: grant.caveats,
          proof: grant.proof,
        },
        detail: `${shortDid(grant.subject)} → ${shortDid(grant.holder)} [${grant.can.join(', ')}]`,
      };
    },

    'POST /verify/invocation': async (body) => {
      const input = requireObject(body, 'invocation');
      const trustedRoots = requireStringArray(input['trustedRoots'], 'trustedRoots');
      const selfDid = input['selfDid'];
      if (typeof selfDid !== 'string') {
        throw new AddError('CLI_INPUT_MALFORMED', '"selfDid" is required');
      }

      const result = await verifyInvocation(input['invocation'], input['chain'], {
        selfDid,
        trustedRoots,
        nonceStore: nonces,
        ledger: consumption,
        ...(input['args'] === undefined ? {} : { args: input['args'] }),
      });

      return {
        status: 200,
        body: { holder: result.holder, cmd: result.cmd, on: result.on },
        detail: `${shortDid(result.holder)} invoked ${result.cmd}`,
      };
    },

    'POST /trust/receipts': async (body) => {
      const input = requireObject(body, 'receipt');
      const entry = await attestations.record(input['receipt'], {
        ...(input['invocation'] === undefined ? {} : { invocation: input['invocation'] }),
        ...(input['ack'] === undefined ? {} : { ack: input['ack'] }),
      });
      return {
        status: 201,
        body: { digest: entry.digest, grade: entry.grade, subject: entry.subject },
        detail: `${entry.outcome} about ${shortDid(entry.subject)} — grade ${style.bold(entry.grade)}`,
      };
    },

    'GET /trust/score': async (_body, url) => {
      const subject = url.searchParams.get('subject');
      if (subject === null) {
        throw new AddError('CLI_INPUT_MALFORMED', 'query parameter "subject" is required');
      }
      const trust = (url.searchParams.get('trust') ?? '').split(',').filter(Boolean);

      const score = scoreSubject(subject, await attestations.about(subject), {
        issuerWeight: weightTrustedIssuers(trust),
      });

      return {
        status: 200,
        body: score,
        detail: `${shortDid(subject)}: ${score.verdict}${
          score.lowerBound === undefined ? '' : ` (${score.lowerBound.toFixed(3)})`
        }`,
      };
    },

    'GET /': async () => ({
      status: 200,
      body: {
        name: 'agent-mesh dev',
        protocol: 'ADD 0.1',
        warning: 'Development daemon. In-memory, loopback-only, not a production registry.',
        routes: Object.keys(routes),
      },
      detail: 'info',
    }),
  };

  const server = createServer((request, response) => {
    void handle(request, response);
  });

  async function handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const url = new URL(request.url ?? '/', 'http://localhost');
    const key = `${request.method ?? 'GET'} ${url.pathname}`;
    const at = Math.floor(Date.now() / 1000);

    const route = routes[key];
    if (route === undefined) {
      log({ at, method: request.method ?? 'GET', path: url.pathname, status: 404, detail: 'no route' });
      respond(response, 404, { error: { code: 'CLI_NO_ROUTE', message: `no route for ${key}` } });
      return;
    }

    try {
      const body = request.method === 'POST' ? await readJson(request) : undefined;
      const result = await route(body, url);
      log({ at, method: request.method ?? 'GET', path: url.pathname, status: result.status, detail: result.detail });
      respond(response, result.status, result.body);
    } catch (error) {
      // Protocol errors carry a stable code, and surfacing it is the entire
      // point of the event log: "why was this rejected" answered in one line.
      const code = isAddError(error) ? error.code : 'CLI_INTERNAL';
      const message = error instanceof Error ? error.message : String(error);
      const status = isAddError(error) ? 400 : 500;
      log({ at, method: request.method ?? 'GET', path: url.pathname, status, detail: `${code}` });
      respond(response, status, { error: { code, message } });
    }
  }

  function respond(response: ServerResponse, status: number, body: unknown): void {
    const payload = JSON.stringify(body, null, 2);
    response.writeHead(status, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(payload),
    });
    response.end(payload);
  }

  const host = options.host ?? '127.0.0.1';
  const requestedPort = options.port ?? 4000;

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(requestedPort, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : requestedPort;

  return {
    server,
    port,
    url: `http://${host}:${port}`,
    events,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

export function renderDevBanner(server: DevServer): string {
  return [
    '',
    `  ${style.bold('agent-mesh dev')}  ${style.grey('ADD 0.1 local mesh')}`,
    `  ${style.grey('listening on')} ${style.cyan(server.url)}`,
    '',
    `  ${style.grey('POST')} /registry/manifests    ${style.grey('publish a signed manifest')}`,
    `  ${style.grey('GET ')} /registry/find         ${style.grey('?ability=&resource=')}`,
    `  ${style.grey('POST')} /verify/chain          ${style.grey('verify a delegation chain or add1. token')}`,
    `  ${style.grey('POST')} /verify/invocation     ${style.grey('verify proof of possession')}`,
    `  ${style.grey('POST')} /trust/receipts        ${style.grey('record and grade a receipt')}`,
    `  ${style.grey('GET ')} /trust/score           ${style.grey('?subject=&trust=did,did')}`,
    '',
    `  ${style.yellow('In-memory and loopback-only. Not a production registry.')}`,
    '',
  ].join('\n');
}
