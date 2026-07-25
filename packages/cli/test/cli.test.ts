/**
 * Tests for the ADD Protocol CLI.
 *
 * The dev daemon is exercised over real HTTP on an ephemeral port rather than
 * by calling its handlers directly, so routing, body limits, and status codes
 * are covered rather than assumed.
 */

import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createSigner, generateKeyPair, isAddError, verifyEnvelope, type AddError } from '@agentmesh/core';
import { attenuateDelegation, encodeToken, issueDelegation, issueInvocation } from '@agentmesh/delegation';
import { issueManifest } from '@agentmesh/manifest';
import { issueAck, issueReceipt } from '@agentmesh/trust';

import {
  createIdentity,
  ensureIgnored,
  identityPath,
  inspectArtifact,
  loadIdentity,
  parseArtifact,
  renderInspect,
  runInit,
  startDevServer,
  type DevServer,
} from '../src/index.js';

const NOW = 1750000000;

function tempProject(): string {
  return mkdtempSync(join(tmpdir(), 'agent-mesh-cli-'));
}

function expectCode(fn: () => unknown, context: string): string {
  try {
    fn();
  } catch (error) {
    assert.ok(isAddError(error), `${context}: expected AddError, got ${String(error)}`);
    return (error as AddError).code;
  }
  assert.fail(`${context}: expected a throw`);
}

// ---------------------------------------------------------------------------

describe('agent-mesh identity storage', () => {
  let root: string;

  beforeEach(() => {
    root = tempProject();
  });

  it('creates an identity and round-trips it', () => {
    const { keyPair } = createIdentity(root, '2026-07-25T00:00:00.000Z');
    const { keyPair: loaded, identity } = loadIdentity(root);

    assert.equal(loaded.did, keyPair.did);
    assert.equal(identity.did, keyPair.did);
  });

  it('never writes the secret key world-readable on POSIX', function () {
    if (process.platform === 'win32') return; // Windows ignores POSIX modes.
    createIdentity(root, '2026-07-25T00:00:00.000Z');
    const mode = statSync(identityPath(root)).mode & 0o777;
    assert.equal(mode, 0o600, `identity file mode should be 0600, got ${mode.toString(8)}`);
  });

  it('refuses to clobber an existing identity', () => {
    createIdentity(root, '2026-07-25T00:00:00.000Z');
    const code = expectCode(() => createIdentity(root, '2026-07-25T00:00:00.000Z'), 'clobber');
    assert.equal(code, 'CLI_IDENTITY_EXISTS');
  });

  it('replaces an identity only with --force', () => {
    const first = createIdentity(root, '2026-07-25T00:00:00.000Z');
    const second = createIdentity(root, '2026-07-25T00:00:01.000Z', { force: true });
    assert.notEqual(first.keyPair.did, second.keyPair.did);
  });

  it('git-ignores the state directory', () => {
    createIdentity(root, '2026-07-25T00:00:00.000Z');
    const gitignore = readFileSync(join(root, '.gitignore'), 'utf8');
    assert.ok(gitignore.includes('.agentmesh/'), 'state directory must be ignored');
  });

  it('does not duplicate an existing gitignore entry', () => {
    writeFileSync(join(root, '.gitignore'), 'node_modules/\n.agentmesh/\n', 'utf8');
    assert.equal(ensureIgnored(root), 'present');
    const contents = readFileSync(join(root, '.gitignore'), 'utf8');
    assert.equal(contents.match(/\.agentmesh\//g)?.length, 1);
  });

  it('preserves an existing gitignore when appending', () => {
    writeFileSync(join(root, '.gitignore'), 'node_modules/\n', 'utf8');
    ensureIgnored(root);
    const contents = readFileSync(join(root, '.gitignore'), 'utf8');
    assert.ok(contents.includes('node_modules/'), 'existing entries must survive');
    assert.ok(contents.includes('.agentmesh/'));
  });

  it('rejects an identity whose stored did does not match its key', () => {
    createIdentity(root, '2026-07-25T00:00:00.000Z');
    const path = identityPath(root);
    const stored = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
    stored['did'] = 'did:key:z6MkSomethingElse';
    writeFileSync(path, JSON.stringify(stored), 'utf8');

    const code = expectCode(() => loadIdentity(root), 'mismatched did');
    assert.equal(code, 'CLI_IDENTITY_MALFORMED');
  });

  it('reports a missing identity actionably', () => {
    const code = expectCode(() => loadIdentity(root), 'missing');
    assert.equal(code, 'CLI_NO_IDENTITY');
  });
});

describe('agent-mesh init', () => {
  it('writes a manifest that actually verifies', async () => {
    const root = tempProject();
    const result = await runInit({
      root,
      name: 'Test Agent',
      domain: 'acme.example',
      ability: 'invoice/read',
      now: NOW,
    });

    const written = JSON.parse(readFileSync(result.manifestPath, 'utf8')) as unknown;
    const verified = await verifyEnvelope(written, { now: NOW + 10 });

    assert.equal(verified.issuer, result.did);
    assert.equal((verified.payload as { name: string }).name, 'Test Agent');
    rmSync(root, { recursive: true, force: true });
  });

  it('scaffolds a manifest whose domain claim is unverified until fetched', async () => {
    const root = tempProject();
    const result = await runInit({ root, domain: 'acme.example', now: NOW });

    const inspected = await inspectArtifact(result.manifest, { now: NOW + 10 });
    assert.equal(inspected.kind, 'manifest');
    assert.ok(
      inspected.caveats.some((caveat) => caveat.includes('UNVERIFIED')),
      'a scaffolded manifest must not imply its domain is proven',
    );
    rmSync(root, { recursive: true, force: true });
  });
});

describe('agent-mesh inspect', () => {
  const signer = createSigner(generateKeyPair());
  const holder = createSigner(generateKeyPair());

  it('parses an add1. token and a raw JSON envelope alike', async () => {
    const delegation = await issueDelegation(signer, {
      aud: holder.did,
      can: ['a/b'],
      on: '*',
      iat: NOW,
      ttlSeconds: 60,
    });

    const fromToken = parseArtifact(encodeToken([delegation]));
    const fromJson = parseArtifact(JSON.stringify(delegation));

    assert.deepEqual((fromToken as unknown[])[0], delegation);
    assert.deepEqual(fromJson, delegation);
  });

  it('classifies each artifact kind', async () => {
    const delegation = await issueDelegation(signer, {
      aud: holder.did,
      can: ['a/b'],
      on: '*',
      iat: NOW,
      ttlSeconds: 60,
    });
    const invocation = await issueInvocation(holder, {
      aud: signer.did,
      cmd: 'a/b',
      on: 'https://x.test/1',
      prf: 'udigest',
      iat: NOW,
      ttlSeconds: 60,
    });
    const manifest = await issueManifest(signer, {
      name: 'x',
      endpoints: [{ id: 'e', protocol: 'http', url: 'https://x.test/api' }],
      capabilities: [{ ability: 'a/b', on: '*', endpoint: 'e' }],
      iat: NOW,
      ttlSeconds: 60,
    });
    const ack = await issueAck(signer, { inv: 'udigest', aud: holder.did, iat: NOW });

    const cases: [unknown, string][] = [
      [[delegation], 'delegation-chain'],
      [delegation, 'delegation'],
      [invocation, 'invocation'],
      [manifest, 'manifest'],
      [ack, 'ack'],
    ];

    for (const [artifact, expected] of cases) {
      const result = await inspectArtifact(artifact, { now: NOW + 5 });
      assert.equal(result.kind, expected);
      assert.ok(result.envelopes.every((e) => e.signatureValid), `${expected} should verify`);
    }
  });

  it('reports an invalid signature without throwing', async () => {
    const delegation = await issueDelegation(signer, {
      aud: holder.did,
      can: ['a/b'],
      on: '*',
      iat: NOW,
      ttlSeconds: 60,
    });
    const tampered = structuredClone(delegation) as unknown as Record<string, unknown>;
    (tampered['payload'] as Record<string, unknown>)['can'] = ['a/evil'];

    const result = await inspectArtifact(tampered, { now: NOW + 5 });
    assert.equal(result.envelopes[0]?.signatureValid, false);
    assert.ok(result.envelopes[0]?.error?.includes('SIGNATURE_INVALID'));

    // Rendering must not throw on a bad artifact — inspect is a diagnostic tool.
    assert.ok(renderInspect(result).length > 0);
  });

  it('states what a delegation chain does not establish', async () => {
    const delegation = await issueDelegation(signer, {
      aud: holder.did,
      can: ['a/b'],
      on: '*',
      iat: NOW,
      ttlSeconds: 60,
    });
    const result = await inspectArtifact([delegation], { now: NOW + 5 });
    assert.ok(
      result.caveats.some((caveat) => caveat.includes('bearer credential')),
      'a chain must be flagged as a bearer credential',
    );
  });

  it('rejects input that is neither a token nor JSON', () => {
    const code = expectCode(() => parseArtifact('not a token'), 'garbage');
    assert.equal(code, 'CLI_INPUT_MALFORMED');
  });
});

describe('agent-mesh dev daemon', () => {
  let dev: DevServer;
  let base: string;

  const acme = createSigner(generateKeyPair());
  const orchestrator = createSigner(generateKeyPair());
  const worker = createSigner(generateKeyPair());

  before(async () => {
    // Port 0 asks the OS for a free port, so the suite cannot collide with a
    // developer's running daemon.
    dev = await startDevServer({ port: 0, quiet: true });
    base = dev.url;
  });

  after(async () => {
    await dev.close();
  });

  const post = async (path: string, body: unknown): Promise<{ status: number; json: any }> => {
    const response = await fetch(`${base}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    return { status: response.status, json: await response.json() };
  };

  const get = async (path: string): Promise<{ status: number; json: any }> => {
    const response = await fetch(`${base}${path}`);
    return { status: response.status, json: await response.json() };
  };

  it('serves an index describing itself as a development tool', async () => {
    const { status, json } = await get('/');
    assert.equal(status, 200);
    assert.match(json.warning, /not a production registry/i);
  });

  it('404s an unknown route with a stable code', async () => {
    const { status, json } = await get('/nope');
    assert.equal(status, 404);
    assert.equal(json.error.code, 'CLI_NO_ROUTE');
  });

  it('publishes and finds a manifest', async () => {
    const manifest = await issueManifest(acme, {
      name: 'Acme',
      domains: ['acme.example'],
      endpoints: [{ id: 'a2a', protocol: 'a2a', url: 'https://acme.example/a2a' }],
      capabilities: [{ ability: 'invoice/read', on: 'https://acme.example/i/*', endpoint: 'a2a' }],
      ttlSeconds: 3600,
    });

    const published = await post('/registry/manifests', {
      manifest,
      origin: { domain: 'acme.example', https: true, via: 'well-known' },
    });
    assert.equal(published.status, 201);
    assert.deepEqual(published.json.verifiedDomains, ['acme.example']);

    const found = await get('/registry/find?ability=invoice/read');
    assert.equal(found.status, 200);
    assert.equal(found.json.matches.length, 1);
    assert.equal(found.json.matches[0].subject, acme.did);
  });

  it('requires the ability query parameter', async () => {
    const { status, json } = await get('/registry/find');
    assert.equal(status, 400);
    assert.equal(json.error.code, 'CLI_INPUT_MALFORMED');
  });

  it('verifies a delegation chain and reports the effective grant', async () => {
    const root = await issueDelegation(acme, {
      aud: orchestrator.did,
      can: ['invoice/read', 'invoice/list'],
      on: 'https://acme.example/i/*',
      ttlSeconds: 600,
    });
    const chain = await attenuateDelegation(orchestrator, [root], {
      aud: worker.did,
      can: ['invoice/read'],
      on: 'https://acme.example/i/7',
      ttlSeconds: 300,
    });

    const { status, json } = await post('/verify/chain', {
      token: encodeToken(chain),
      trustedRoots: [acme.did],
    });

    assert.equal(status, 200);
    assert.equal(json.holder, worker.did);
    assert.deepEqual(json.can, ['invoice/read']);
  });

  it('rejects a chain whose root is not trusted, with the protocol code', async () => {
    const root = await issueDelegation(acme, {
      aud: worker.did,
      can: ['invoice/read'],
      on: '*',
      ttlSeconds: 600,
    });

    const { status, json } = await post('/verify/chain', {
      chain: [root],
      trustedRoots: [orchestrator.did],
    });

    assert.equal(status, 400);
    assert.equal(json.error.code, 'DELEGATION_ROOT_UNTRUSTED');
  });

  it('verifies an invocation and then refuses its replay', async () => {
    const chain = [
      await issueDelegation(acme, {
        aud: worker.did,
        can: ['invoice/read'],
        on: 'https://acme.example/i/9',
        ttlSeconds: 600,
      }),
    ];
    const grant = await post('/verify/chain', { chain, trustedRoots: [acme.did] });
    const invocation = await issueInvocation(worker, {
      aud: acme.did,
      cmd: 'invoice/read',
      on: 'https://acme.example/i/9',
      prf: grant.json.proof,
      ttlSeconds: 60,
    });

    const first = await post('/verify/invocation', {
      invocation,
      chain,
      selfDid: acme.did,
      trustedRoots: [acme.did],
    });
    assert.equal(first.status, 200);
    assert.equal(first.json.holder, worker.did);

    const replay = await post('/verify/invocation', {
      invocation,
      chain,
      selfDid: acme.did,
      trustedRoots: [acme.did],
    });
    assert.equal(replay.status, 400);
    assert.equal(replay.json.error.code, 'INVOCATION_REPLAYED');
  });

  it('records a receipt and scores its subject', async () => {
    const chain = [
      await issueDelegation(acme, {
        aud: worker.did,
        can: ['invoice/read'],
        on: 'https://acme.example/i/11',
        ttlSeconds: 600,
      }),
    ];
    const grant = await post('/verify/chain', { chain, trustedRoots: [acme.did] });
    const invocation = await issueInvocation(worker, {
      aud: acme.did,
      cmd: 'invoice/read',
      on: 'https://acme.example/i/11',
      prf: grant.json.proof,
      ttlSeconds: 60,
    });

    const { envelopeDigest } = await import('@agentmesh/core');
    const invDigest = envelopeDigest(invocation as never);
    const ack = await issueAck(acme, { inv: invDigest, aud: worker.did });
    const receipt = await issueReceipt(worker, {
      sub: acme.did,
      inv: invDigest,
      ack: envelopeDigest(ack as never),
      cmd: 'invoice/read',
      on: 'https://acme.example/i/11',
      outcome: 'success',
    });

    const recorded = await post('/trust/receipts', { receipt, invocation, ack });
    assert.equal(recorded.status, 201);
    assert.equal(recorded.json.grade, 'acknowledged');

    const trusted = await get(
      `/trust/score?subject=${encodeURIComponent(acme.did)}&trust=${encodeURIComponent(worker.did)}`,
    );
    assert.equal(trusted.json.verdict, 'scored');

    // The same evidence, weighted by an observer who trusts nobody.
    const untrusted = await get(`/trust/score?subject=${encodeURIComponent(acme.did)}`);
    assert.equal(untrusted.json.verdict, 'insufficient-evidence');
  });

  it('logs every request as a mesh event', () => {
    assert.ok(dev.events.length > 0);
    const event = dev.events.find((entry) => entry.path === '/registry/manifests');
    assert.equal(event?.status, 201);
  });
});
