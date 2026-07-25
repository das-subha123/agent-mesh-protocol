/**
 * `agent-mesh init` and `agent-mesh keygen`.
 *
 * The three-minute path from nothing to a signed, resolvable agent.
 */

import { createSigner, nowSeconds } from '@agentmesh/core';
import { issueManifest, type ManifestCapability, type ManifestEndpoint } from '@agentmesh/manifest';

import {
  createIdentity,
  displayPath,
  identityPath,
  loadIdentity,
  manifestPath,
  writeManifest,
} from '../identity.js';
import { fields, heading, info, style, warn } from '../output.js';

export interface InitOptions {
  readonly root: string;
  readonly name?: string;
  readonly domain?: string;
  readonly url?: string;
  readonly ability?: string;
  readonly protocol?: 'a2a' | 'mcp' | 'http';
  readonly ttlSeconds?: number;
  readonly force?: boolean;
  /** Injected for deterministic tests. */
  readonly now?: number;
}

export interface InitResult {
  readonly did: string;
  readonly identityPath: string;
  readonly manifestPath: string;
  readonly manifest: unknown;
}

/** Scaffolds an identity and a signed `agent.json`. */
export async function runInit(options: InitOptions): Promise<InitResult> {
  const now = options.now ?? nowSeconds();
  const name = options.name ?? 'My ADD Agent';
  const domain = options.domain ?? 'localhost';
  const url = options.url ?? 'https://localhost:8080/a2a';
  const protocol = options.protocol ?? 'a2a';
  const ability = options.ability ?? 'example/ping';

  const { keyPair } = createIdentity(options.root, new Date(now * 1000).toISOString(), {
    ...(options.force === undefined ? {} : { force: options.force }),
  });
  const { keyPair: loaded } = loadIdentity(options.root);

  const endpoint: ManifestEndpoint = { id: 'main', protocol, url };
  const capability: ManifestCapability = { ability, on: '*', endpoint: 'main' };

  const manifest = await issueManifest(createSigner(loaded), {
    name,
    description: 'Scaffolded by agent-mesh init.',
    domains: [domain],
    endpoints: [endpoint],
    capabilities: [capability],
    delegation: { required: false, invocationRequired: false },
    iat: now,
    ttlSeconds: options.ttlSeconds ?? 86400,
  });

  const written = writeManifest(options.root, manifest);

  return {
    did: keyPair.did,
    identityPath: identityPath(options.root),
    manifestPath: written,
    manifest,
  };
}

export function renderInit(result: InitResult, options: InitOptions): string {
  const lines: string[] = [];

  lines.push(heading('Agent initialized'));
  lines.push(
    fields([
      ['DID', style.cyan(result.did)],
      ['Identity', displayPath(result.identityPath)],
      ['Manifest', displayPath(result.manifestPath)],
    ]),
  );

  lines.push('');
  lines.push(
    warn(
      `${style.bold('Your secret key is on disk in plain text.')} ${STATE_NOTE}`,
    ),
  );

  lines.push('');
  lines.push(heading('Next'));
  lines.push(
    [
      `  ${style.grey('1.')} Serve the manifest at ${style.cyan(`https://${options.domain ?? 'localhost'}/.well-known/agent.json`)}`,
      `  ${style.grey('2.')} Start the local mesh:  ${style.bold('agent-mesh dev')}`,
      `  ${style.grey('3.')} Inspect any envelope:  ${style.bold('agent-mesh inspect <token>')}`,
    ].join('\n'),
  );

  lines.push('');
  lines.push(
    info(
      `A domain is only ${style.bold('verified')} when the manifest is fetched over HTTPS from it — a signature alone never proves domain control.`,
    ),
  );

  return lines.join('\n');
}

const STATE_NOTE =
  'It was added to .gitignore, but ADD identities cannot be revoked, so treat a leak as permanent.';

export interface KeygenResult {
  readonly did: string;
  readonly secretKey: string;
}

/** Prints a fresh identity without touching the filesystem. */
export function renderKeygen(result: KeygenResult, revealSecret: boolean): string {
  const rows: (readonly [string, string])[] = [['DID', style.cyan(result.did)]];
  if (revealSecret) {
    rows.push(['Secret key', style.red(result.secretKey)]);
  }

  const lines = [heading('Generated identity'), fields(rows)];
  lines.push('');
  lines.push(
    revealSecret
      ? warn('Secret printed to stdout — do not do this in a shared terminal or CI log.')
      : info(`Pass ${style.bold('--reveal')} to print the secret key, or ${style.bold('agent-mesh init')} to store it.`),
  );
  return lines.join('\n');
}
